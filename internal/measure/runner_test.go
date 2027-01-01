package measure

import (
	"context"
	"database/sql"
	"log/slog"
	"path/filepath"
	"reflect"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/creynal/msp-probe/internal/health"
	"github.com/creynal/msp-probe/internal/store"
)

type memorySink struct {
	mu      sync.Mutex
	records map[string][]Record
	states  map[string][]health.State
}

func (s *memorySink) Measure(r Record) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.records[r.Link] = append(s.records[r.Link], r)
}

func (s *memorySink) Report(name string, state health.State, _ error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if list := s.states[name]; len(list) == 0 || list[len(list)-1] != state {
		s.states[name] = append(list, state)
	}
}

// runLinks runs for d, then stops.
func runLinks(t *testing.T, d time.Duration, now func() time.Time, probe func(context.Context, Link) Result, links ...Link) *memorySink {
	t.Helper()
	sink := &memorySink{records: make(map[string][]Record), states: make(map[string][]health.State)}
	ctx, cancel := context.WithCancel(t.Context())
	r := Runner{Links: links, Probe: probe, Now: now, Log: slog.New(slog.DiscardHandler)}
	done := make(chan struct{})
	go func() { r.Run(ctx, sink); close(done) }()
	time.Sleep(d)
	cancel()
	<-done
	return sink
}

func icmpLink(name string) Link {
	return Link{Name: name, Path: "lan", Protocol: ICMP, Target: "192.0.2.1", Every: 30 * time.Second, Timeout: 2 * time.Second}
}

func TestFailingLinkIsIsolated(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sink := runLinks(t, 20*time.Minute+5*time.Second, time.Now, func(ctx context.Context, l Link) Result {
			switch l.Name {
			case "hanging":
				<-ctx.Done()
				return Result{Outcome: Expired, Cause: CauseTimeout}
			case "blocked":
				return Result{Outcome: NotSent, Cause: CauseInterface}
			case "denied":
				return Result{Outcome: NotSent, Cause: CausePermission}
			}
			time.Sleep(10 * ms)
			return ok(10)
		}, icmpLink("good"), icmpLink("hanging"), icmpLink("blocked"), icmpLink("denied"))
		for name, want := range map[string]struct {
			verdict       Verdict
			sent, notDone int
			state         health.State
		}{
			"good":    {VerdictOK, 10, 0, health.Healthy},
			"hanging": {VerdictNoAnswer, 10, 0, health.Healthy}, // the probe itself works
			"blocked": {VerdictNotMeasured, 0, 10, health.Unreachable},
			"denied":  {VerdictNotMeasured, 0, 10, health.Denied},
		} {
			full := 0
			for _, r := range sink.records[name] {
				if r.Complete {
					full++
					if r.Verdict != want.verdict || r.Planned != 10 || r.Sent != want.sent || r.NotDone != want.notDone || r.Target != "192.0.2.1" {
						t.Errorf("%s: %+v", name, r)
					}
				}
			}
			if full < 3 {
				t.Errorf("%s: %d complete windows", name, full)
			}
			if got := sink.states[health.LinkPrefix+name]; !reflect.DeepEqual(got, []health.State{want.state}) {
				t.Errorf("%s: states %v", name, got)
			}
		}
	})
}

// The probe planned at the very first instant is counted, hence done.
func TestStartOnAPlannedInstant(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sink := &memorySink{records: make(map[string][]Record), states: make(map[string][]health.State)}
		ctx, cancel := context.WithTimeout(t.Context(), 6*time.Minute)
		defer cancel()
		r := Runner{Links: []Link{icmpLink("a")}, Now: time.Now, Log: slog.New(slog.DiscardHandler),
			Probe: func(context.Context, Link) Result { return ok(10) },
			phase: func(time.Duration) time.Duration { return 0 }}
		r.Run(ctx, sink)
		if first := sink.records["a"][0]; first.Planned != 10 || first.NotDone != 0 {
			t.Errorf("first window = %+v", first.Aggregate)
		}
	})
}

func TestStopDuringAProbe(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := icmpLink("a")
		l.Timeout = 25 * time.Second
		sink := runLinks(t, 31*time.Second, time.Now, func(ctx context.Context, _ Link) Result {
			<-ctx.Done()
			return Result{Outcome: Expired}
		}, l)
		for _, r := range sink.records["a"] {
			if r.Expired > 1 { // at most the first one had time to expire
				t.Errorf("interrupted probe counted as lost: %+v", r)
			}
		}
	})
}

func TestClockChangeWhileRunning(t *testing.T) {
	for _, step := range []time.Duration{time.Hour, -time.Hour} {
		synctest.Test(t, func(t *testing.T) {
			start := time.Now()
			now := func() time.Time {
				if time.Since(start) >= 17*time.Minute {
					return time.Now().Round(0).Add(step)
				}
				return time.Now().Round(0)
			}
			sink := runLinks(t, 34*time.Minute, now, func(context.Context, Link) Result { return ok(10) }, icmpLink("a"))
			received, notDone := 0, 0
			for _, r := range sink.records["a"] {
				received += r.Received
				notDone += r.NotDone
				if r.End.Before(r.Start) || r.End.Sub(r.Start) > Window {
					t.Errorf("window %v to %v", r.Start, r.End)
				}
			}
			if received < 66 || received > 69 || notDone > 1 {
				t.Errorf("step %v: %d received, %d not done", step, received, notDone)
			}
		})
	}
}

func TestSaveAndLatest(t *testing.T) {
	s, err := store.Open(t.Context(), filepath.Join(t.TempDir(), "state"), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	at := time.Date(2026, 1, 2, 8, 0, 0, 0, time.UTC)
	record := func(link string, minute int, results ...Result) Record {
		start := at.Add(time.Duration(minute) * time.Minute)
		return Record{link, "vpn", ICMP, "192.0.2.1", summarize(start, start.Add(Window), true, len(results), results)}
	}
	last := []Record{
		record("full", 5, ok(10), failed, ok(30), expired, unsent),
		record("single", 0, ok(7)),
		record("silent", 0, expired),
		record("clock set back", -60, ok(1)), // the last one saved
	}
	var got map[string]Record
	if err := s.Update(t.Context(), func(tx *sql.Tx) error {
		if err := Save(t.Context(), tx, []Record{record("full", 0, ok(1)), record("clock set back", 0, expired)}); err != nil {
			return err
		}
		// Without a planned probe, a window says nothing.
		if err := Save(t.Context(), tx, append(last, record("empty", 0), record("full", 10))); err != nil {
			return err
		}
		got, err = Latest(t.Context(), tx)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if len(got) != len(last) {
		t.Errorf("%d links, want %d", len(got), len(last))
	}
	for _, want := range last {
		if want.Causes == nil {
			want.Causes = map[string]int{}
		}
		if !reflect.DeepEqual(got[want.Link], want) {
			t.Errorf("%s:\n%+v\nwant\n%+v", want.Link, got[want.Link], want)
		}
	}
}
