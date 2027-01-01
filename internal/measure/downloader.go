package measure

import (
	"context"
	"log/slog"
	"math/rand/v2"
	"time"

	"github.com/creynal/msp-probe/internal/health"
)

// DownloadSink receives the results. It never blocks.
type DownloadSink interface {
	Download(d Download)
	Report(collector string, state health.State, err error)
}

// Downloader runs the tests one at a time: two of them would share the link.
type Downloader struct {
	Targets []DownloadTarget
	Test    func(ctx context.Context, t DownloadTarget) Download
	// Last tells when each target was last tested: a restart does not add a
	// test.
	Last func(ctx context.Context) (map[string]Download, error)
	Now  func() time.Time
	Log  *slog.Logger

	random func(time.Duration) time.Duration // replaced by tests
}

const (
	// A service restarting in a loop does not reach the first test. The
	// random part spreads the sites that share a server.
	firstDelay  = 5 * time.Minute
	firstSpread = time.Hour
	// Nothing was sent: trying again costs nothing.
	downloadRetry = 15 * time.Minute
)

// Run tests until ctx ends.
func (r *Downloader) Run(ctx context.Context, sink DownloadSink) {
	random := r.random
	if random == nil {
		random = rand.N[time.Duration]
	}
	last, err := r.Last(ctx)
	if err != nil {
		if ctx.Err() == nil {
			r.Log.Warn("cannot read the last throughput tests", "cause", err)
		}
		last = nil
	}
	now := r.Now()
	due := make([]time.Time, len(r.Targets))
	blocked := make([]string, len(r.Targets))
	for i, t := range r.Targets {
		due[i] = now.Add(firstDelay + random(firstSpread))
		// Neither the date of another target of that name, nor that of a test
		// that used nothing, matters.
		if d := last[t.Name]; d.URL == t.URL && d.Bytes > 0 && d.At.Add(t.Every).After(due[i]) && !d.At.After(now) {
			due[i] = d.At.Add(t.Every)
		}
	}
	// postpone chooses a moment after the next opening, not the same for all
	// the sites.
	postpone := func(t DownloadTarget, now time.Time) time.Time {
		start, length := opening(t.Active, now)
		if length == 0 {
			return now.Add(t.Every)
		}
		return start.Add(random(length))
	}
	for {
		next := 0
		for i, t := range r.Targets {
			if now := r.Now(); due[i].Sub(now) > t.Every+firstDelay+firstSpread {
				// The clock went back, unless the opening is that far.
				if start, _ := opening(t.Active, now); due[i].Sub(start) > firstSpread {
					due[i] = now.Add(t.Every)
				}
			}
			if due[i].Before(due[next]) {
				next = i
			}
		}
		if wait := due[next].Sub(r.Now()); wait > 0 {
			select {
			case <-ctx.Done():
				return
			case <-time.After(min(wait, time.Minute)): // notices a clock change
			}
			continue
		}
		t := r.Targets[next]
		at := r.Now().UTC()
		if t.Active != nil && !t.Active(at) {
			due[next] = postpone(t, at)
			continue
		}
		d := r.Test(ctx, t)
		d.At = at
		sink.Download(d) // even when interrupted: it used the link
		if ctx.Err() != nil {
			return
		}
		name := health.ThroughputPrefix + t.Name
		if d.sent {
			due[next] = at.Add(t.Every)
			if blocked[next] != "" {
				r.Log.Info("throughput test restored", "target", t.Name)
			}
			blocked[next] = ""
			sink.Report(name, health.Healthy, nil)
			continue
		}
		due[next] = at.Add(downloadRetry)
		if d.Cause != blocked[next] {
			r.Log.Warn("throughput test not possible, the link is not at fault", "target", t.Name, "cause", d.Cause)
			blocked[next] = d.Cause
		}
		state := health.Unreachable
		if d.Cause == CausePermission {
			state = health.Denied
		}
		sink.Report(name, state, health.Fault(d.Cause, notSentText(d.Cause)))
	}
}

// opening returns the first active instant from now on, and how long it
// lasts, up to firstSpread. The length is zero if there is none.
func opening(active func(time.Time) bool, now time.Time) (start time.Time, length time.Duration) {
	if active == nil {
		return now, firstSpread
	}
	// A weekly period may not exist on the day of a time change.
	const step, farthest = 5 * time.Minute, 15 * 24 * time.Hour
	start = now
	for !active(start) {
		if start = start.Truncate(step).Add(step); start.Sub(now) > farthest {
			return now, 0
		}
	}
	for end := start; length < firstSpread && active(end); length = end.Sub(start) {
		end = end.Truncate(step).Add(step)
	}
	return start, min(length, firstSpread)
}
