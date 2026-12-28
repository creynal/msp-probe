package measure

import (
	"reflect"
	"testing"
	"time"
)

func TestMerge(t *testing.T) {
	at := time.Date(2026, 1, 2, 8, 0, 0, 0, time.UTC)
	window := func(i int, complete bool, results ...Result) Record {
		return Record{Link: "box", Aggregate: summarize(at.Add(time.Duration(i)*Window), at.Add(time.Duration(i+1)*Window), complete, 4, results)}
	}
	ok := func(ms int) Result { return Result{Outcome: Received, RTT: time.Duration(ms) * time.Millisecond} }
	m := Merge([]Record{
		window(0, true, ok(1), ok(2), ok(3), Result{Outcome: Expired, Cause: "timeout"}),
		window(1, true, Result{Outcome: Expired, Cause: "timeout"}, Result{Outcome: Failed, Cause: "tls"}),
		window(2, false, ok(9), ok(5), ok(7)),
	})
	ratio := 3.0 / 9
	want := Record{Link: "box", Aggregate: Aggregate{Start: at, End: at.Add(3 * Window), Merged: 3,
		Planned: 12, Sent: 9, Received: 6, Expired: 2, Failed: 1, NotDone: 3, Unanswered: &ratio,
		RTT:    &RTT{Min: time.Millisecond, Median: 4500 * time.Microsecond, P95: 9 * time.Millisecond, Max: 9 * time.Millisecond},
		Causes: map[string]int{"timeout": 2, "tls": 1}, Verdict: VerdictPartial}}
	if !reflect.DeepEqual(m, want) {
		t.Errorf("got  %+v %+v\nwant %+v %+v", m, m.RTT, want, want.RTT)
	}
	if m := Merge([]Record{window(0, true), window(1, true)}); m.RTT != nil || m.Unanswered != nil || m.Verdict != VerdictNotMeasured {
		t.Errorf("nothing sent: %+v", m)
	}
}
