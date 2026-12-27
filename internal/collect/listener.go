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
	"github.com/creynal/msp-probe/internal/inventory"
)

const (
	flushEvery  = 10 * time.Second
	maxRefresh  = 5 * time.Minute
	retryAfter  = 5 * time.Second
	reportEvery = time.Minute
	stopWithin  = 10 * time.Second

	queueSize = 1024
	maxFacts  = 10000
)

// Listener passively observes interfaces until its context ends.
type Listener struct {
	Interfaces  []string
	RecentAfter time.Duration // sightings are confirmed often enough for it
	Open        func(name string) (capture.Handle, error)
	Write       func(ctx context.Context, list []inventory.Observation) error
	Now         func() time.Time
	Log         *slog.Logger
	// Tasks are optional active collectors. They must return once their
	// context ends; emit never blocks.
	Tasks []func(ctx context.Context, emit func(inventory.Observation))
}

// counters never include names or addresses.
type counters struct {
	frames     atomic.Uint64
	rejected   atomic.Uint64 // malformed frames
	queueLost  atomic.Uint64 // the writer was too slow
	kernelLost atomic.Uint64 // the process was too slow
}

type session struct {
	*Listener
	counters
	queue chan inventory.Observation
}

// Run returns an error if capture is not permitted or if the last results
// could not be written. An unavailable interface is retried and does not
// affect the others.
func (l *Listener) Run(ctx context.Context) error {
	s := &session{Listener: l, queue: make(chan inventory.Observation, queueSize)}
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
			return failures[i]
		}
	}

	var readers sync.WaitGroup // every sender to the queue
	for i, name := range l.Interfaces {
		readers.Go(func() { s.listen(ctx, name, handles[i], failures[i]) })
	}
	for _, task := range l.Tasks {
		readers.Go(func() { task(ctx, s.emit) })
	}
	go func() {
		readers.Wait()
		close(s.queue)
	}()
	return s.record(ctx)
}

// listen keeps one interface open, reporting only changes of state.
func (s *session) listen(ctx context.Context, name string, h capture.Handle, err error) {
	reported := ""
	for {
		if err == nil {
			s.Log.Info("écoute démarrée", "interface", name)
			reported = ""
			err = s.read(ctx, name, h)
		}
		if ctx.Err() != nil {
			return
		}
		if text := err.Error(); text != reported {
			s.Log.Warn("écoute indisponible, nouvelles tentatives en cours", "interface", name, "cause", text)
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
		now := s.Now().UTC()
		if !now.Before(nextCount) {
			count()
			nextCount = now.Add(reportEvery)
		}
		s.frames.Add(1)
		list, err := decode.Frame(buffer[:n], now, name)
		if err != nil {
			s.rejected.Add(1)
			continue
		}
		for _, o := range list {
			if o.MAC == own {
				continue // e.g. the lease granted to this host
			}
			s.emit(o)
		}
	}
}

func (s *session) emit(o inventory.Observation) {
	select {
	case s.queue <- o:
	default:
		s.queueLost.Add(1)
	}
}

// record is the only writer. A failed write is kept and tried again.
func (s *session) record(ctx context.Context) error {
	r := newRecorder(min(maxRefresh, s.RecentAfter/3), maxFacts)
	flush := func(ctx context.Context, all bool) error {
		list, done := r.due(s.Now(), all)
		if len(list) == 0 {
			return nil
		}
		if err := s.Write(ctx, list); err != nil {
			return err
		}
		done()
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
				r.add(o)
				continue
			}
			// The service context is over: allow a bounded last write.
			last, cancel := context.WithTimeout(context.WithoutCancel(ctx), stopWithin)
			defer cancel()
			err := flush(last, true)
			s.summary(r)
			if err != nil {
				return fmt.Errorf("dernières observations non enregistrées : %w", err)
			}
			return nil
		case <-ticker.C:
			if ctx.Err() != nil {
				continue // the readers are stopping
			}
			if err := flush(ctx, false); err != nil && ctx.Err() == nil {
				if !failing {
					s.Log.Error("enregistrement impossible, nouvelles tentatives en cours", "cause", err)
				}
				failing = true
			} else if failing && err == nil {
				s.Log.Info("enregistrement rétabli")
				failing = false
			}
			if lost := s.lost(r); lost > reported && !s.Now().Before(nextReport) {
				s.Log.Warn("observations perdues", "noyau", s.kernelLost.Load(), "file", s.queueLost.Load(), "table", r.dropped)
				reported, nextReport = lost, s.Now().Add(reportEvery)
			}
		}
	}
}

func (s *session) lost(r *recorder) uint64 {
	return s.kernelLost.Load() + s.queueLost.Load() + r.dropped
}

func (s *session) summary(r *recorder) {
	s.Log.Info("écoute arrêtée", "trames", s.frames.Load(), "refusées", s.rejected.Load(), "perdues", s.lost(r))
}
