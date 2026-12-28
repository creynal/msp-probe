package measure

import (
	"math"
	"sync"
	"testing"
	"time"
)

const ms = time.Millisecond

func ok(rtt int) Result { return Result{Outcome: Received, RTT: time.Duration(rtt) * ms} }

var (
	expired = Result{Outcome: Expired, Cause: "timeout"}
	failed  = Result{Outcome: Failed, Cause: "tls"}
	unsent  = Result{Outcome: NotSent, Cause: "no_route"}
	pending = Result{}
)

func TestSummarize(t *testing.T) {
	series := func(n int) (list []Result) {
		for i := range n {
			list = append(list, ok(i+1))
		}
		return list
	}
	const none = -1
	for _, tt := range []struct {
		name                                     string
		planned                                  int
		results                                  []Result
		sent, received, expired, failed, notDone int
		unanswered                               float64 // none if unknown
		min, median, p95, max, variation         float64 // milliseconds
		verdict                                  Verdict
	}{
		{"known series", 5, []Result{ok(10), ok(20), ok(15), ok(40), ok(12)}, 5, 5, 0, 0, 0,
			0, 10, 15, 40, 40, (10 + 5 + 25 + 28) / 4.0, VerdictOK},
		{"even count", 4, []Result{ok(4), ok(1), ok(3), ok(2)}, 4, 4, 0, 0, 0, 0, 1, 2.5, 4, 4, 2, VerdictOK},
		{"identical", 3, []Result{ok(7), ok(7), ok(7)}, 3, 3, 0, 0, 0, 0, 7, 7, 7, 7, 0, VerdictOK},
		{"percentile of 20", 20, series(20), 20, 20, 0, 0, 0, 0, 1, 10.5, 19, 20, 1, VerdictOK},
		{"percentile of 100", 100, series(100), 100, 100, 0, 0, 0, 0, 1, 50.5, 95, 100, 1, VerdictOK},
		// The variation skips the lost probe: |30-10|, |20-30|.
		{"partial loss", 4, []Result{ok(10), expired, ok(30), ok(20)}, 4, 3, 1, 0, 0, 0.25, 10, 20, 30, 30, 15, VerdictPartial},
		{"single answer", 2, []Result{expired, ok(9)}, 2, 1, 1, 0, 0, 0.5, 9, 9, 9, 9, none, VerdictPartial},
		{"total loss", 3, []Result{expired, expired, expired}, 3, 0, 3, 0, 0, 1, none, none, none, none, none, VerdictNoAnswer},
		{"application failure", 2, []Result{failed, expired}, 2, 0, 1, 1, 0, 1, none, none, none, none, none, VerdictFailing},
		{"nothing sent", 3, []Result{unsent, unsent, unsent}, 0, 0, 0, 0, 3, none, none, none, none, none, none, VerdictNotMeasured},
		{"nothing planned", 0, nil, 0, 0, 0, 0, 0, none, none, none, none, none, none, VerdictNotMeasured},
		// Loss is computed on what was sent, not on what was planned.
		{"collection problem", 10, []Result{ok(5), expired, unsent, pending}, 2, 1, 1, 0, 8, 0.5, 5, 5, 5, 5, none, VerdictPartial},
	} {
		t.Run(tt.name, func(t *testing.T) {
			a := summarize(time.Time{}, time.Time{}, true, tt.planned, tt.results)
			if a.Planned != tt.planned || a.Sent != tt.sent || a.Received != tt.received || a.Expired != tt.expired ||
				a.Failed != tt.failed || a.NotDone != tt.notDone || a.Verdict != tt.verdict {
				t.Errorf("counts = %+v", a)
			}
			same := func(name string, got *time.Duration, want float64) {
				if (got == nil) != (want == none) || got != nil && math.Abs(float64(*got)/float64(ms)-want) > 1e-6 {
					t.Errorf("%s = %v, want %v ms", name, got, want)
				}
			}
			if (a.Unanswered == nil) != (tt.unanswered == none) || a.Unanswered != nil && *a.Unanswered != tt.unanswered {
				t.Errorf("unanswered = %v, want %v", a.Unanswered, tt.unanswered)
			}
			if a.RTT == nil {
				a.RTT = &RTT{}
				if tt.min != none {
					t.Fatal("no RTT")
				}
				return
			}
			same("min", &a.RTT.Min, tt.min)
			same("median", &a.RTT.Median, tt.median)
			same("p95", &a.RTT.P95, tt.p95)
			same("max", &a.RTT.Max, tt.max)
			same("variation", a.RTT.Variation, tt.variation)
		})
	}
	a := summarize(time.Time{}, time.Time{}, true, 4, []Result{failed, expired, unsent, failed})
	if len(a.Causes) != 3 || a.Causes["tls"] != 2 || a.Causes["timeout"] != 1 || a.Causes["no_route"] != 1 {
		t.Errorf("causes = %v", a.Causes)
	}
}

// machine simulates both clocks and probes one target on schedule.
type machine struct {
	t      *testing.T
	now    Instant
	s      *Series
	plan   Schedule
	result func() Result
	list   []Aggregate
}

func boot(t *testing.T, wall string, plan Schedule) *machine {
	t.Helper()
	at, err := time.Parse(time.RFC3339, wall)
	if err != nil {
		t.Fatal(err)
	}
	m := &machine{t: t, now: Instant{Wall: at}, plan: plan, result: func() Result { return ok(10) }}
	m.s = NewSeries(plan, 5*time.Second, m.now)
	return m
}

func (m *machine) pass(d time.Duration) {
	m.now.Wall, m.now.Mono = m.now.Wall.Add(d), m.now.Mono+d
}

// run lives through d, probing at each planned instant.
func (m *machine) run(d time.Duration) {
	end := m.now.Mono + d
	for {
		planned := m.plan.Next(m.now.Wall)
		wait := planned.Sub(m.now.Wall)
		if m.now.Mono+wait > end {
			m.pass(end - m.now.Mono)
			m.list = append(m.list, m.s.Collect(m.now)...)
			return
		}
		m.pass(wait)
		p := m.s.Begin(planned, m.now)
		m.s.Finish(p, m.result())
		m.list = append(m.list, m.s.Collect(m.now)...)
	}
}

func (m *machine) stop() []Aggregate { return append(m.list, m.s.Close(m.now)...) }

type wantWindow struct {
	start, end    string
	complete      bool
	planned, sent int
}

func (m *machine) check(got []Aggregate, want ...wantWindow) {
	m.t.Helper()
	if len(got) != len(want) {
		m.t.Fatalf("%d windows, want %d: %+v", len(got), len(want), got)
	}
	for i, w := range want {
		a := got[i]
		if a.Start.Format(time.RFC3339) != w.start || a.End.Format(time.RFC3339) != w.end || a.Complete != w.complete || a.Planned != w.planned || a.Sent != w.sent {
			m.t.Errorf("window %d = %v to %v, complete %v, planned %d, sent %d, want %+v", i, a.Start, a.End, a.Complete, a.Planned, a.Sent, w)
		}
	}
}

var every30 = Schedule{Every: 30 * time.Second}

func TestIncompleteWindows(t *testing.T) {
	m := boot(t, "2026-01-02T08:03:10Z", every30)
	m.run(8 * time.Minute)
	m.check(m.stop(),
		wantWindow{"2026-01-02T08:03:10Z", "2026-01-02T08:05:00Z", false, 3, 3},
		wantWindow{"2026-01-02T08:05:00Z", "2026-01-02T08:10:00Z", true, 10, 10},
		wantWindow{"2026-01-02T08:10:00Z", "2026-01-02T08:11:10Z", false, 3, 3})
}

func TestMissedProbesAreCounted(t *testing.T) {
	m := boot(t, "2026-01-02T08:00:00Z", every30)
	m.run(time.Minute)
	m.pass(12 * time.Minute) // the process was stuck, both clocks went on
	m.run(2 * time.Minute)
	got := m.stop()
	m.check(got,
		wantWindow{"2026-01-02T08:00:00Z", "2026-01-02T08:05:00Z", true, 10, 2},
		wantWindow{"2026-01-02T08:05:00Z", "2026-01-02T08:10:00Z", true, 10, 0},
		wantWindow{"2026-01-02T08:10:00Z", "2026-01-02T08:15:00Z", true, 10, 3},
		// Stopped on the boundary: the probe planned at 08:15:00 is next.
		wantWindow{"2026-01-02T08:15:00Z", "2026-01-02T08:15:00Z", false, 1, 1})
	if got[1].Verdict != VerdictNotMeasured || got[1].Unanswered != nil || got[1].NotDone != 10 {
		t.Errorf("window without probe = %+v", got[1])
	}
}

// Local time changes do not exist in UTC: neither hole nor double window.
func TestDaylightSavingChanges(t *testing.T) {
	paris, err := time.LoadLocation("Europe/Paris")
	if err != nil {
		t.Skip("fuseaux horaires absents : ", err)
	}
	for _, start := range []string{"2026-03-29T00:29:45Z", "2026-10-25T00:29:45Z"} {
		m := boot(t, start, every30)
		m.now.Wall = m.now.Wall.In(paris)
		m.s = NewSeries(every30, 5*time.Second, m.now)
		m.run(time.Hour + 30*time.Second)
		if len(m.list) != 13 {
			t.Fatalf("%s: %d windows, want 13", start, len(m.list))
		}
		for i, a := range m.list[1:] { // the first one is incomplete
			if !a.Complete || a.Planned != 10 || a.NotDone != 0 || a.Start.Location() != time.UTC || !a.Start.Equal(m.list[i].End) {
				t.Errorf("%s: window %d = %+v", start, i, a)
			}
		}
	}
}

func TestClockCorrections(t *testing.T) {
	t.Run("forward, e.g. no battery-backed clock", func(t *testing.T) {
		m := boot(t, "1970-01-01T00:00:00Z", every30)
		m.run(time.Minute + 10*time.Second)
		m.now.Wall = time.Date(2026, 1, 2, 8, 1, 0, 0, time.UTC)
		m.run(5 * time.Minute)
		m.check(m.stop(),
			wantWindow{"1970-01-01T00:00:00Z", "1970-01-01T00:01:10Z", false, 3, 2},
			wantWindow{"2026-01-02T08:01:30Z", "2026-01-02T08:05:00Z", false, 7, 7},
			wantWindow{"2026-01-02T08:05:00Z", "2026-01-02T08:06:00Z", false, 3, 3})
	})
	t.Run("backward", func(t *testing.T) {
		m := boot(t, "2026-01-02T08:00:10Z", every30)
		m.run(2 * time.Minute)
		m.now.Wall = m.now.Wall.Add(-time.Hour)
		m.run(4 * time.Minute)
		m.check(m.stop(),
			wantWindow{"2026-01-02T08:00:10Z", "2026-01-02T08:02:10Z", false, 4, 4},
			wantWindow{"2026-01-02T07:02:30Z", "2026-01-02T07:05:00Z", false, 5, 5},
			wantWindow{"2026-01-02T07:05:00Z", "2026-01-02T07:06:10Z", false, 3, 3})
	})
	t.Run("small correction", func(t *testing.T) {
		m := boot(t, "2026-01-02T08:00:00Z", every30)
		m.run(2 * time.Minute)
		m.now.Wall = m.now.Wall.Add(-time.Second)
		m.run(3*time.Minute + 10*time.Second)
		if len(m.list) != 1 || !m.list[0].Complete || m.list[0].NotDone < 0 {
			t.Errorf("windows = %+v", m.list)
		}
	})
}

func TestResultsStayInTheirWindow(t *testing.T) {
	m := boot(t, "2026-01-02T08:00:00Z", Schedule{Every: 5 * time.Minute, Phase: 5*time.Minute - ms})
	planned := m.plan.Next(m.now.Wall)
	m.pass(5*time.Minute + 2*ms) // started just after the boundary
	p := m.s.Begin(planned, m.now)
	m.pass(4 * time.Second)
	if got := m.s.Collect(m.now); len(got) != 0 {
		t.Fatalf("window returned before its last result: %+v", got)
	}
	m.s.Finish(p, ok(4000))
	m.pass(2 * time.Second)
	got := m.s.Collect(m.now)
	m.check(got, wantWindow{"2026-01-02T08:00:00Z", "2026-01-02T08:05:00Z", true, 1, 1})

	// A result after the grace period is ignored, not moved.
	m = boot(t, "2026-01-02T08:04:59Z", Schedule{Every: time.Second})
	late := m.s.Begin(m.now.Wall, m.now)
	m.pass(7 * time.Second)
	got = m.s.Collect(m.now)
	m.s.Finish(late, ok(1))
	if len(got) != 1 || got[0].Sent != 0 || got[0].NotDone != 1 {
		t.Errorf("windows = %+v", got)
	}
	if rest := m.s.Close(m.now); len(rest) != 1 || rest[0].Received != 0 {
		t.Errorf("late result moved: %+v", rest)
	}
}

func TestSchedule(t *testing.T) {
	at := func(s string) time.Time {
		v, err := time.Parse(time.RFC3339, s)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	s := Schedule{Every: time.Minute, Phase: 20 * time.Second}
	if got := s.Next(at("2026-01-02T08:00:20Z")); !got.Equal(at("2026-01-02T08:01:20Z")) {
		t.Errorf("next = %v", got)
	}
	if got := s.Next(at("2026-01-02T08:00:19Z")); !got.Equal(at("2026-01-02T08:00:20Z")) {
		t.Errorf("next = %v", got)
	}
	for _, tt := range []struct {
		start, end string
		want       int
	}{
		{"2026-01-02T08:00:00Z", "2026-01-02T08:05:00Z", 5},
		{"2026-01-02T08:00:20Z", "2026-01-02T08:01:20Z", 1}, // the end is excluded
		{"2026-01-02T08:00:21Z", "2026-01-02T08:01:20Z", 0},
		{"1969-12-31T23:59:00Z", "1970-01-01T00:01:00Z", 2},
		{"2026-01-02T08:05:00Z", "2026-01-02T08:00:00Z", 0},
	} {
		if got := s.count(at(tt.start), at(tt.end)); got != tt.want {
			t.Errorf("%s to %s: %d, want %d", tt.start, tt.end, got, tt.want)
		}
	}
}

func TestConcurrentProbes(t *testing.T) {
	m := boot(t, "2026-01-02T08:00:00Z", Schedule{Every: time.Second})
	var wg sync.WaitGroup
	for range 100 {
		p := m.s.Begin(m.now.Wall, m.now)
		wg.Go(func() { m.s.Finish(p, ok(1)) })
		wg.Go(func() { m.s.Collect(m.now) })
	}
	wg.Wait()
	m.pass(time.Second)
	if got := m.s.Close(m.now); len(got) != 1 || got[0].Received != 100 {
		t.Errorf("windows = %+v", got)
	}
}
