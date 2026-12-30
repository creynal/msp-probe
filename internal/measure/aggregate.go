// Package measure computes link quality from individual probes. The
// conventions are described in docs/measurements.md.
package measure

import (
	"slices"
	"time"
)

// Window is the period summarized by one aggregate.
const Window = 5 * time.Minute

// Outcome of one planned probe.
type Outcome int

const (
	Received Outcome = iota + 1 // valid answer from the target
	Expired                     // sent, no answer in time
	Failed                      // sent, explicit error: refusal, certificate, status...
	NotSent                     // local problem: says nothing about the link
)

// Result of one probe. RTT is only meaningful when Received, Cause otherwise.
type Result struct {
	Outcome Outcome
	RTT     time.Duration
	Cause   string // short stable code, e.g. "tls"
}

// Verdict sums up a window without concluding about anything but the target.
type Verdict string

const (
	VerdictOK          Verdict = "ok"           // every probe sent was answered
	VerdictPartial     Verdict = "partial"      // some were
	VerdictNoAnswer    Verdict = "no_answer"    // only silence: down, or filtered
	VerdictFailing     Verdict = "failing"      // no valid answer, explicit errors
	VerdictNotMeasured Verdict = "not_measured" // nothing was sent
)

// Aggregate summarizes the probes planned in [Start, End).
type Aggregate struct {
	Start    time.Time `json:"start"`
	End      time.Time `json:"end"`
	Complete bool      `json:"complete"` // covers a whole window
	// Merged is the number of windows combined to save space, see Merge.
	Merged int `json:"merged,omitempty"`

	Planned  int `json:"planned"`
	Sent     int `json:"sent"` // Received + Expired + Failed
	Received int `json:"received"`
	Expired  int `json:"expired"`
	Failed   int `json:"failed"`
	NotDone  int `json:"not_done"` // Planned - Sent

	Unanswered *float64       `json:"unanswered_ratio"` // absent when nothing was sent
	RTT        *RTT           `json:"rtt"`              // absent without a valid answer
	Causes     map[string]int `json:"causes,omitempty"`
	Verdict    Verdict        `json:"verdict"`
}

// RTT describes the valid answers only.
type RTT struct {
	Min    time.Duration `json:"min_ns"`
	Median time.Duration `json:"median_ns"`
	P95    time.Duration `json:"p95_ns"`
	Max    time.Duration `json:"max_ns"`
	// Variation is the mean absolute difference between successive valid
	// answers. It needs two of them.
	Variation *time.Duration `json:"variation_ns"`
}

// summarize takes the results in the order in which they were planned; a
// probe that never finished has a zero Outcome.
func summarize(start, end time.Time, complete bool, planned int, results []Result) Aggregate {
	a := Aggregate{Start: start, End: end, Complete: complete}
	var rtts []time.Duration
	for _, r := range results {
		switch r.Outcome {
		case Received:
			a.Received++
			rtts = append(rtts, r.RTT)
			continue
		case Expired:
			a.Expired++
		case Failed:
			a.Failed++
		}
		if r.Cause != "" {
			if a.Causes == nil {
				a.Causes = make(map[string]int)
			}
			a.Causes[r.Cause]++
		}
	}
	// A small clock correction may repeat a planned instant.
	a.Planned = max(planned, len(results))
	a.RTT = describe(rtts)
	a.derive()
	return a
}

// derive computes what the counts imply.
func (a *Aggregate) derive() {
	a.Sent = a.Received + a.Expired + a.Failed
	a.NotDone = a.Planned - a.Sent
	if a.Sent > 0 {
		ratio := float64(a.Sent-a.Received) / float64(a.Sent)
		a.Unanswered = &ratio
	}
	a.Verdict = a.verdict()
}

func (a Aggregate) verdict() Verdict {
	switch {
	case a.Sent == 0:
		return VerdictNotMeasured
	case a.Received == a.Sent:
		return VerdictOK
	case a.Received > 0:
		return VerdictPartial
	case a.Failed > 0:
		return VerdictFailing
	}
	return VerdictNoAnswer
}

// Merge combines successive windows of one link. Counts and extremes stay
// exact. The median is that of the medians, the 95th percentile the highest
// one, and the variation is lost.
func Merge(list []Record) Record {
	m := list[0]
	m.Aggregate = Aggregate{Start: m.Start, End: list[len(list)-1].End, Complete: true}
	var medians []time.Duration
	for _, r := range list {
		m.Merged += max(1, r.Merged)
		m.Complete = m.Complete && r.Complete
		m.Planned += r.Planned
		m.Received += r.Received
		m.Expired += r.Expired
		m.Failed += r.Failed
		for cause, n := range r.Causes {
			if m.Causes == nil {
				m.Causes = make(map[string]int)
			}
			m.Causes[cause] += n
		}
		if r.RTT == nil {
			continue
		}
		medians = append(medians, r.RTT.Median)
		if m.RTT == nil {
			m.RTT = &RTT{Min: r.RTT.Min}
		}
		m.RTT.Min, m.RTT.Max, m.RTT.P95 = min(m.RTT.Min, r.RTT.Min), max(m.RTT.Max, r.RTT.Max), max(m.RTT.P95, r.RTT.P95)
	}
	if m.RTT != nil {
		m.RTT.Median = describe(medians).Median
	}
	m.derive()
	return m
}

func describe(rtts []time.Duration) *RTT {
	n := len(rtts)
	if n == 0 {
		return nil
	}
	var variation *time.Duration
	if n > 1 {
		var sum time.Duration
		for i := 1; i < n; i++ {
			sum += (rtts[i] - rtts[i-1]).Abs()
		}
		mean := sum / time.Duration(n-1)
		variation = &mean
	}
	sorted := slices.Sorted(slices.Values(rtts))
	return &RTT{
		Min:       sorted[0],
		Median:    (sorted[(n-1)/2] + sorted[n/2]) / 2,
		P95:       sorted[(95*n+99)/100-1], // nearest rank
		Max:       sorted[n-1],
		Variation: variation,
	}
}
