package measure

import (
	"context"
	"log/slog"
	"math/rand/v2"
	"sync"
	"time"

	"github.com/creynal/msp-probe/internal/health"
)

// Protocol used to measure a link.
type Protocol string

const (
	ICMP  Protocol = "icmp"
	DNS   Protocol = "dns"
	HTTPS Protocol = "https"
)

// Link is a target designated by the configuration.
type Link struct {
	Name      string
	Path      string // expected path, for the reader
	Protocol  Protocol
	Target    string // address, or URL for HTTPS
	Query     string // DNS name asked
	Interface string // the only one allowed, or "" to follow the routes
	Every     time.Duration
	Timeout   time.Duration // shorter than Every
	// Active tells when to measure, in steps of five minutes; nil: always.
	Active func(time.Time) bool
}

// Sink receives the results. It never blocks.
type Sink interface {
	Measure(r Record)
	Report(collector string, state health.State, err error)
}

// Runner probes each link on its own schedule: one that hangs or fails does
// not delay the others.
type Runner struct {
	Links []Link
	Probe func(ctx context.Context, link Link) Result
	Now   func() time.Time
	Log   *slog.Logger

	phase func(every time.Duration) time.Duration // replaced by tests
}

const (
	// maxLate is the longest delay after which a planned probe is given up.
	maxLate = 2 * time.Second
	// checkEvery bounds the time needed to notice a clock change.
	checkEvery = 10 * time.Second
)

// Run measures until ctx ends, then hands over the unfinished windows.
func (r *Runner) Run(ctx context.Context, sink Sink) {
	var links sync.WaitGroup
	for _, l := range r.Links {
		links.Go(func() { r.watch(ctx, l, sink) })
	}
	links.Wait()
}

func (r *Runner) watch(ctx context.Context, l Link, sink Sink) {
	origin := time.Now()
	now := func() Instant { return Instant{Wall: r.Now(), Mono: time.Since(origin)} }
	// A random phase spreads the links, and the probes of all sites.
	phase := r.phase
	if phase == nil {
		phase = rand.N[time.Duration]
	}
	schedule := Schedule{Every: l.Every, Phase: phase(l.Every).Truncate(time.Millisecond)}
	// The present instant is included, as in the count of planned probes.
	upcoming := func() time.Time { return schedule.Next(r.Now().Add(-time.Millisecond)) }
	series := NewSeries(schedule, l.Timeout+maxLate+time.Second, now())
	series.active = l.Active
	active := func(t time.Time) bool { return l.Active == nil || l.Active(t) }
	emit := func(list []Aggregate) {
		for _, a := range list {
			sink.Measure(Record{Link: l.Name, Path: l.Path, Protocol: l.Protocol, Target: l.Target, Aggregate: a})
		}
	}
	defer func() { emit(series.Close(now())) }()

	blocked := "" // cause already logged
	paused := false
	planned := upcoming()
	for {
		at := r.Now()
		if planned.Before(at) {
			at = planned // a probe about to begin, slightly late
		}
		if active(at) == paused {
			paused = !paused
			if paused {
				blocked = ""
				sink.Report(health.LinkPrefix+l.Name, health.Disabled, health.Fault(health.CauseSchedule, "outside its hours"))
			} else {
				sink.Report(health.LinkPrefix+l.Name, health.Pending, nil) // until the next probe
			}
		}
		wait := planned.Sub(r.Now())
		if wait > l.Every || wait < -maxLate { // clock change, or stuck process
			planned = upcoming()
			continue
		}
		if wait > 0 {
			emit(series.Collect(now()))
			select {
			case <-ctx.Done():
				return
			case <-time.After(min(wait, checkEvery)):
			}
			continue
		}
		if !active(planned) {
			planned = schedule.Next(planned)
			continue
		}
		p := series.Begin(planned, now())
		result := r.once(ctx, l)
		if ctx.Err() != nil {
			return // interrupted: neither an answer nor a loss
		}
		series.Finish(p, result)
		planned = schedule.Next(planned)

		if result.Outcome != NotSent {
			if blocked != "" {
				r.Log.Info("measurement restored", "link", l.Name)
			}
			blocked = ""
			sink.Report(health.LinkPrefix+l.Name, health.Healthy, nil)
			continue
		}
		if result.Cause != blocked {
			r.Log.Warn("measurement not possible, the link is not at fault", "link", l.Name, "cause", result.Cause)
			blocked = result.Cause
		}
		state := health.Unreachable
		if result.Cause == CausePermission {
			state = health.Denied
		}
		sink.Report(health.LinkPrefix+l.Name, state, health.Fault(result.Cause, notSentText(result.Cause)))
	}
}

func (r *Runner) once(ctx context.Context, l Link) Result {
	ctx, cancel := context.WithTimeout(ctx, l.Timeout)
	defer cancel()
	return r.Probe(ctx, l)
}
