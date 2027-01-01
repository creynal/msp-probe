package outbox_test

import (
	"database/sql"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/creynal/msp-probe/internal/health"
	"github.com/creynal/msp-probe/internal/ingesttest"
	"github.com/creynal/msp-probe/internal/measure"
	"github.com/creynal/msp-probe/internal/outbox"
)

// window ends now. Without a planned probe, it only tells that the link was
// being measured.
func (p *probe) window(link string, verdict measure.Verdict) measure.Record {
	a := measure.Aggregate{Start: p.now.Add(-measure.Window), End: p.now, Complete: true, Planned: 10}
	rtt := &measure.RTT{Min: time.Millisecond, Median: 2 * time.Millisecond, P95: 3 * time.Millisecond, Max: 4 * time.Millisecond}
	switch verdict {
	case measure.VerdictOK:
		a.Received, a.RTT = 10, rtt
	case measure.VerdictPartial:
		a.Received, a.Expired, a.RTT = 9, 1, rtt
	case measure.VerdictNoAnswer:
		a.Expired = 10
	case "":
		a.Planned = 0
	}
	return measure.Record{Link: link, Path: "lan", Protocol: measure.ICMP, Target: "192.168.1.1", Aggregate: a}
}

// live lets five minutes pass for each verdict and returns what was queued,
// as "minutes:verdict×windows" for each event.
func (p *probe) live(verdicts ...measure.Verdict) string {
	p.t.Helper()
	var list []string
	for _, v := range verdicts {
		p.pass(measure.Window)
		p.update(func(tx *sql.Tx) error { return p.write(tx, []measure.Record{p.window("box", v)}, false) })
		list = append(list, p.sent()...)
	}
	return strings.Join(list, " ")
}

// sent empties the queue.
func (p *probe) sent() (list []string) {
	p.t.Helper()
	r := ingesttest.New(p.s.Probe().UUID)
	p.send(r)
	for _, l := range r.Links {
		list = append(list, fmt.Sprintf("%d-%d:%s×%d", int(l.Start.Sub(p.run).Minutes()), int(l.End.Sub(p.run).Minutes()), l.Verdict, max(1, l.Merged)))
	}
	return list
}

func TestWindowsAreGrouped(t *testing.T) {
	t.Parallel()
	const ok, partial, down, none = measure.VerdictOK, measure.VerdictPartial, measure.VerdictNoAnswer, measure.Verdict("")
	hour := slices.Repeat([]measure.Verdict{ok}, 12)
	for name, test := range map[string]func(p *probe) (got, want string){
		"steady": func(p *probe) (string, string) {
			// The first result does not wait.
			return p.live(slices.Concat(hour, hour)...), "0-5:ok×1 5-60:ok×11 60-120:ok×12"
		},
		"failure and recovery": func(p *probe) (string, string) {
			p.live(hour...)
			got := p.live(ok, ok, down) // told at once, after what came before
			if want := "60-70:ok×2 70-75:no_answer×1"; got != want {
				return got, want
			}
			return p.live(down, down, ok, ok, ok, ok, ok, ok, ok), "75-85:no_answer×2 85-90:ok×1 90-120:ok×6"
		},
		"each window differs": func(p *probe) (string, string) {
			return p.live(ok, partial, ok, partial), "0-5:ok×1 5-10:partial×1 10-15:ok×1 15-20:partial×1"
		},
		"rare probes": func(p *probe) (string, string) {
			return p.live(none, ok, none, none, ok, none, none, ok, none, none, ok, none), "5-10:ok×1 10-60:ok×10"
		},
		"never measured": func(p *probe) (string, string) {
			return p.live(slices.Repeat([]measure.Verdict{none}, 13)...), ""
		},
		"gap": func(p *probe) (string, string) {
			p.live(ok, ok)
			p.pass(20 * time.Minute)
			return p.live(ok, ok), "5-10:ok×1"
		},
		"stop in the middle of an hour": func(p *probe) (string, string) {
			p.live(ok, ok, ok)
			if err := p.s.Close(); err != nil {
				p.t.Fatal(err)
			}
			p.open()
			p.pass(3 * time.Hour)
			p.save() // nothing measured since, the link may not even exist any more
			return strings.Join(p.sent(), " "), "5-15:ok×2"
		},
		"last window late": func(p *probe) (string, string) {
			p.live(hour[1:]...)
			p.pass(measure.Window)
			last := p.window("box", ok)
			p.pass(time.Minute)
			p.save()
			if got := p.sent(); got != nil {
				return strings.Join(got, " "), ""
			}
			p.update(func(tx *sql.Tx) error { return p.write(tx, []measure.Record{last}, false) })
			return strings.Join(p.sent(), " "), "5-60:ok×11"
		},
		"clock set back": func(p *probe) (string, string) {
			p.live(ok, ok, ok)
			p.pass(-48 * time.Hour)
			p.save()
			return strings.Join(p.sent(), " "), "5-15:ok×2"
		},
		"other target": func(p *probe) (string, string) {
			p.live(ok, ok)
			p.pass(measure.Window)
			w := p.window("box", ok)
			w.Target = "192.168.1.2"
			p.update(func(tx *sql.Tx) error { return p.write(tx, []measure.Record{w}, false) })
			return strings.Join(p.sent(), " "), "5-10:ok×1 10-15:ok×1"
		},
	} {
		t.Run(name, func(t *testing.T) {
			if got, want := test(newProbe(t)); got != want {
				t.Errorf("got  %s\nwant %s", got, want)
			}
		})
	}
}

// Links do not wait for each other, and a group keeps exact counts.
func TestGroupsAreSeparate(t *testing.T) {
	t.Parallel()
	p := newProbe(t)
	r := ingesttest.New(p.s.Probe().UUID)
	for i := range 12 {
		p.pass(measure.Window)
		other := measure.VerdictOK
		if i == 6 {
			other = measure.VerdictPartial
		}
		p.update(func(tx *sql.Tx) error {
			return p.write(tx, []measure.Record{p.window("a", measure.VerdictOK), p.window("b", other)}, false)
		})
	}
	p.send(r)
	events, planned, received := map[string]int{}, map[string]int{}, map[string]int{}
	for _, l := range r.Links {
		events[l.Link]++
		planned[l.Link] += l.Planned
		received[l.Link] += l.Received
	}
	if events["a"] != 2 || events["b"] != 5 || planned["a"] != 120 || planned["b"] != 120 || received["a"] != 120 || received["b"] != 119 {
		t.Errorf("events %v, planned %v, received %v", events, planned, received)
	}
}

// Without space, nothing is queued; the hour waits for better days.
func TestGroupsWaitWithoutSpace(t *testing.T) {
	t.Parallel()
	p := newProbe(t)
	p.live(measure.VerdictOK, measure.VerdictOK)
	p.pass(2 * time.Hour)
	p.update(func(tx *sql.Tx) error {
		return outbox.Record(t.Context(), tx, outbox.Change{Reduced: true, RecentAfter: recentAfter,
			Health: health.Snapshot{Service: health.Service{StartedAt: p.run, Heartbeat: p.now}}})
	})
	if got := p.sent(); got != nil {
		t.Errorf("queued without space: %v", got)
	}
	p.save()
	if got := strings.Join(p.sent(), " "); got != "5-10:ok×1" {
		t.Errorf("afterwards: %s", got)
	}
}
