package collect

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/creynal/msp-probe/internal/capture"
	"github.com/creynal/msp-probe/internal/decode"
	"github.com/creynal/msp-probe/internal/health"
	"github.com/creynal/msp-probe/internal/inventory"
	"github.com/creynal/msp-probe/internal/measure"
)

const (
	flushEvery  = 10 * time.Second
	maxRefresh  = 5 * time.Minute
	retryAfter  = 5 * time.Second
	reportEvery = time.Minute
	// HeartbeatEvery is the longest silence of a running service.
	HeartbeatEvery = time.Minute
	stopWithin     = 10 * time.Second
	// stopAloneWithin is added to it when the last results cannot be saved.
	stopAloneWithin = 5 * time.Second

	queueSize = 1024
	maxFacts  = 10000
)

// Listener passively observes interfaces until its context ends.
type Listener struct {
	Interfaces  []string
	RecentAfter time.Duration // sightings are confirmed often enough for it
	Open        func(name string) (capture.Handle, error)
	Write       func(ctx context.Context, batch Batch) error
	Version     string
	// MachineUptime is that of the machine when the service started, in
	// seconds. Nil if unknown.
	MachineUptime *int64
	// ClockSet tells that the system has set the time since it started. Nil
	// or false if unknown.
	ClockSet func() bool
	Now      func() time.Time
	Log      *slog.Logger
	// Tasks are optional active collectors. They must return once their
	// context ends; emit never blocks.
	Tasks []func(ctx context.Context, sink Sink)
}

// Batch is saved in one transaction.
type Batch struct {
	Observations []inventory.Observation
	Links        []measure.Record
	Samples      []measure.Sample
	Downloads    []measure.Download
	Health       health.Snapshot
}

// counters never include names or addresses.
type counters struct {
	frames     atomic.Uint64
	rejected   atomic.Uint64 // malformed frames
	queueLost  atomic.Uint64 // the writer was too slow
	kernelLost atomic.Uint64 // the process was too slow
	tableLost  atomic.Uint64 // too many distinct facts
}

type session struct {
	*Listener
	counters
	*monitor
	started time.Time
	queue   chan inventory.Observation
}

// Run returns an error if capture is not permitted or if the last results
// could not be written. An unavailable interface is retried and does not
// affect the others.
func (l *Listener) Run(ctx context.Context) error {
	s := &session{Listener: l, queue: make(chan inventory.Observation, queueSize), started: l.Now(),
		monitor: newMonitor(l.Now, l.refresh())}
	s.held = l.MachineUptime != nil && *l.MachineUptime < int64(bootedWithin/time.Second)
	handles := make([]capture.Handle, len(l.Interfaces))
	failures := make([]error, len(l.Interfaces))
	for i, name := range l.Interfaces {
		handles[i], failures[i] = l.Open(name)
		if errors.Is(failures[i], capture.ErrPermission) {
			for _, h := range handles[:i] {
				if h != nil {
					h.Close()
				}
			}
			s.Report(health.CapturePrefix+name, health.Denied, failures[i])
			return errors.Join(failures[i], s.save(ctx, nil, true))
		}
	}

	var readers sync.WaitGroup // every sender to the queue
	for i, name := range l.Interfaces {
		readers.Go(func() { s.listen(ctx, name, handles[i], failures[i]) })
	}
	for _, task := range l.Tasks {
		readers.Go(func() { task(ctx, s) })
	}
	go func() {
		readers.Wait()
		close(s.queue)
	}()
	return s.record(ctx)
}

// refresh is short enough for a device seen all the time to stay recent.
func (l *Listener) refresh() time.Duration { return min(maxRefresh, l.RecentAfter/3) }

// listen keeps one interface open, reporting only changes of state.
func (s *session) listen(ctx context.Context, name string, h capture.Handle, err error) {
	reported := ""
	for {
		if err == nil {
			s.Log.Info("capture started", "interface", name)
			reported = ""
			s.Report(health.CapturePrefix+name, health.Healthy, nil)
			err = s.read(ctx, name, h)
		}
		if ctx.Err() != nil {
			return
		}
		s.Report(health.CapturePrefix+name, health.Unreachable, err)
		if text := err.Error(); text != reported {
			s.Log.Warn("capture unavailable, retrying", "interface", name, "cause", text)
			reported = text
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(retryAfter):
		}
		h, err = s.Open(name)
	}
}

func (s *session) read(ctx context.Context, name string, h capture.Handle) error {
	stop := context.AfterFunc(ctx, func() { h.Close() }) // unblocks Read
	defer func() {
		if stop() {
			h.Close()
		}
	}()
	own := h.MAC().String()
	buffer := make([]byte, capture.MaxFrame)
	nextCount := s.Now().Add(reportEvery)
	count := func() {
		if lost, err := h.Lost(); err == nil {
			s.kernelLost.Add(lost)
		}
	}
	for {
		n, err := h.Read(buffer)
		if err != nil {
			count()
			return err
		}
		now := s.Now()
		if !now.Before(nextCount) {
			count()
			nextCount = now.Add(reportEvery)
		}
		s.frames.Add(1)
		s.heard(name)
		list, err := decode.Frame(buffer[:n], now, name)
		if err != nil {
			s.rejected.Add(1)
			continue
		}
		for _, o := range list {
			if o.MAC == own {
				continue // e.g. the lease granted to this host
			}
			s.Emit(o)
		}
	}
}

// Emit implements part of Sink.
func (s *session) Emit(o inventory.Observation) {
	select {
	case s.queue <- o:
	default:
		s.queueLost.Add(1)
	}
}

// record is the only writer. A failed write is kept and tried again.
func (s *session) record(ctx context.Context) error {
	r := newRecorder(s.refresh(), maxFacts)
	var saved time.Time
	held := s.held
	flush := func(ctx context.Context, all bool) error {
		now := s.Now()
		if held && (all || !s.hold(now)) {
			s.release(r, now)
			held = false
		}
		var list []inventory.Observation
		done := func() {}
		if !held {
			list, done = r.due(now, all)
		}
		if !all && len(list) == 0 && !s.pending() && now.Sub(saved) < HeartbeatEvery {
			return nil
		}
		s.tableLost.Store(r.dropped)
		if err := s.save(ctx, list, all); err != nil {
			return err
		}
		done()
		saved = now
		return nil
	}
	ticker := time.NewTicker(flushEvery)
	defer ticker.Stop()
	var reported uint64
	nextReport := s.Now()
	failing := false
	for {
		select {
		case o, open := <-s.queue:
			if open {
				if !held {
					o.ObservedAt = o.ObservedAt.UTC()
				}
				r.add(o)
				continue
			}
			// The service context is over: allow a bounded last write.
			last, cancel := context.WithTimeout(context.WithoutCancel(ctx), stopWithin)
			defer cancel()
			err := flush(last, true)
			s.summary()
			if err != nil {
				return errors.Join(fmt.Errorf("last observations not saved: %w", err), s.saveStop(ctx))
			}
			return nil
		case <-ticker.C:
			if ctx.Err() != nil {
				continue // the readers are stopping
			}
			if err := flush(ctx, false); err != nil && ctx.Err() == nil {
				if !failing {
					s.Log.Error("cannot save, retrying", "cause", err)
				}
				failing = true
			} else if failing && err == nil {
				s.Log.Info("saving restored")
				failing = false
			}
			if lost := s.lost(); lost > reported && !s.Now().Before(nextReport) {
				s.Log.Warn("observations lost", "kernel", s.kernelLost.Load(), "queue", s.queueLost.Load(), "table", s.tableLost.Load())
				reported, nextReport = lost, s.Now().Add(reportEvery)
			}
		}
	}
}

// save writes observations and health together.
func (s *session) save(ctx context.Context, list []inventory.Observation, stopped bool) error {
	now := s.Now().UTC()
	links, samples, downloads, measuredDone := s.measured() // first: a later one marks the state as changed
	collectors, listened, done := s.snapshot()
	service := s.service(now)
	if stopped {
		service.StoppedAt = &now
	}
	if err := s.Write(ctx, Batch{list, links, samples, downloads, health.Snapshot{Service: service, Collectors: collectors, Listened: listened}}); err != nil {
		s.touch()
		return err
	}
	done()
	measuredDone()
	return nil
}

// saveStop tries again without the results, which may be the problem:
// without it, the stop would be taken for a crash.
func (s *session) saveStop(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), stopAloneWithin)
	defer cancel()
	now := s.Now().UTC()
	service := s.service(now)
	service.StoppedAt = &now
	collectors, _, _ := s.snapshot()
	if err := s.Write(ctx, Batch{Health: health.Snapshot{Service: service, Collectors: collectors}}); err != nil {
		return fmt.Errorf("stop not saved: %w", err)
	}
	return nil
}

func (s *session) service(now time.Time) health.Service {
	return health.Service{
		Version: s.Version, StartedAt: s.started.UTC(), MachineUptime: s.MachineUptime, Heartbeat: now,
		Frames: s.frames.Load(), Rejected: s.rejected.Load(), Lost: s.lost(),
	}
}

func (s *session) lost() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.kernelLost.Load() + s.queueLost.Load() + s.tableLost.Load() + s.links.lost + s.samples.lost + s.downloads.lost
}

func (s *session) summary() {
	s.Log.Info("capture stopped", "frames", s.frames.Load(), "rejected", s.rejected.Load(), "lost", s.lost())
}
