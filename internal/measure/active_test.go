package measure

import (
	"context"
	"log/slog"
	"reflect"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/creynal/msp-probe/internal/health"
)

// between is active from one time of the day to another, in UTC. The
// simulated clock starts at midnight, on Saturday 2000-01-01.
func between(from, to time.Duration) func(time.Time) bool {
	return func(t time.Time) bool {
		d := t.Sub(t.Truncate(24 * time.Hour))
		return d >= from && d < to
	}
}

func TestLinkOutsideItsHours(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		var mu sync.Mutex
		var early, late time.Duration
		l := icmpLink("a")
		l.Active = between(30*time.Minute, time.Hour)
		sink := runLinks(t, 90*time.Minute, time.Now, func(context.Context, Link) Result {
			mu.Lock()
			defer mu.Unlock()
			if late = time.Since(start); early == 0 {
				early = late
			}
			return ok(10)
		}, l)
		if early < 30*time.Minute || late >= time.Hour {
			t.Errorf("measured from %v to %v", early, late)
		}
		records := sink.records["a"]
		if len(records) != 6 {
			t.Fatalf("%d windows, want 6: %+v", len(records), records)
		}
		for _, r := range records {
			if !r.Complete || r.Planned != 10 || r.NotDone != 0 {
				t.Errorf("window %+v", r.Aggregate)
			}
		}
		want := []health.State{health.Disabled, health.Pending, health.Healthy, health.Disabled}
		if got := sink.states[health.LinkPrefix+"a"]; !reflect.DeepEqual(got, want) {
			t.Errorf("states %v, want %v", got, want)
		}
	})
}

// The last probe may begin just after the end: the link is paused all the same.
func TestProbeOnTheLastInstant(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sink := &memorySink{records: make(map[string][]Record), states: make(map[string][]health.State)}
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Minute)
		defer cancel()
		l := icmpLink("a")
		l.Active = between(0, 15*time.Minute)
		r := Runner{Links: []Link{l}, Log: slog.New(slog.DiscardHandler),
			Now:   func() time.Time { time.Sleep(ms); return time.Now() }, // a slow machine
			Probe: func(context.Context, Link) Result { return ok(10) },
			phase: func(every time.Duration) time.Duration { return every - ms }}
		r.Run(ctx, sink)
		if got := sink.states[health.LinkPrefix+"a"]; !reflect.DeepEqual(got, []health.State{health.Healthy, health.Disabled}) {
			t.Errorf("states %v", got)
		}
	})
}

func TestRareProbes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := icmpLink("a")
		l.Every = 15 * time.Minute
		sink := runLinks(t, 2*time.Hour+time.Minute, time.Now, func(context.Context, Link) Result { return ok(10) }, l)
		planned, received := 0, 0
		for _, r := range sink.records["a"] {
			planned, received = planned+r.Planned, received+r.Received
		}
		if planned != received || received < 8 || received > 9 || len(sink.records["a"]) < 24 {
			t.Errorf("%d planned, %d received in %d windows", planned, received, len(sink.records["a"]))
		}
	})
}

func TestDownloadHours(t *testing.T) {
	const day = 24 * time.Hour
	noon := between(12*time.Hour, 14*time.Hour)
	weekday := func(t time.Time) bool { return t.Weekday() != time.Saturday && t.Weekday() != time.Sunday }
	for name, tt := range map[string]struct {
		target DownloadTarget
		random func(time.Duration) time.Duration
		run    time.Duration
		want   []time.Duration
	}{
		"opening": {DownloadTarget{Every: day, Active: noon}, nil, 3 * day, []time.Duration{12 * time.Hour, 36 * time.Hour, 60 * time.Hour}},
		"spread": {DownloadTarget{Every: day, Active: noon}, func(d time.Duration) time.Duration { return d - time.Second }, day,
			[]time.Duration{13*time.Hour - time.Second}},
		"spread in short hours": {DownloadTarget{Every: day, Active: between(12*time.Hour, 12*time.Hour+15*time.Minute)},
			func(d time.Duration) time.Duration { return d - time.Second }, day, []time.Duration{12*time.Hour + 15*time.Minute - time.Second}},
		"weekend": {DownloadTarget{Every: time.Hour, Active: func(t time.Time) bool { return weekday(t) && noon(t) }}, nil, 3 * day,
			[]time.Duration{60 * time.Hour, 61 * time.Hour}},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				tt.target.Name, tt.target.URL = "a", "https://a"
				s := newSchedule(tt.target)
				calls := 0
				s.random = func(d time.Duration) time.Duration {
					calls++
					if tt.random == nil {
						return 0
					}
					return tt.random(d)
				}
				s.run(t, tt.run)
				ok := len(s.at) == len(tt.want)
				for i := range min(len(s.at), len(tt.want)) {
					got := s.at[i].Sub(s.start)
					ok = ok && got >= tt.want[i] && got <= tt.want[i]+time.Minute
				}
				if !ok {
					t.Errorf("tests at %v from %v, want after %v", s.at, s.start, tt.want)
				}
				// One choice per opening: it is not made again while waiting.
				if calls > 4 {
					t.Errorf("%d random delays", calls)
				}
			})
		})
	}
	t.Run("clock set back", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			s := newSchedule(DownloadTarget{Name: "a", URL: "https://a", Every: day, Active: noon})
			s.shift = 300 * day
			ctx, cancel := context.WithTimeout(t.Context(), 3*day)
			defer cancel()
			go func() {
				time.Sleep(time.Hour)
				s.mu.Lock()
				s.shift = 0
				s.mu.Unlock()
			}()
			s.Run(ctx, s)
			if len(s.at) < 2 || !noon(s.at[0]) {
				t.Errorf("tests at %v", s.at)
			}
		})
	})
	t.Run("never open", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			s := newSchedule(DownloadTarget{Name: "a", URL: "https://a", Every: time.Hour, Active: func(time.Time) bool { return false }})
			s.run(t, 2*day)
			if len(s.at) != 0 {
				t.Errorf("tests at %v", s.at)
			}
		})
	})
}
