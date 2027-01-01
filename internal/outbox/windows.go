package outbox

import (
	"time"

	"github.com/creynal/msp-probe/internal/measure"
)

const (
	// groupEvery is the period, aligned on UTC, over which the windows of a
	// link are sent as one event as long as its verdict does not change.
	groupEvery = time.Hour
	// groupGrace leaves time for the last window to be saved.
	groupGrace = 2 * time.Minute
)

// windows queues the measurements of the links that should not wait any
// longer. The others stay in link_metrics, hence survive a power cut.
func (w writer) windows() error {
	waiting, err := measure.Waiting(w.ctx, w.tx)
	if err != nil {
		return err
	}
	var last measure.Record // with a verdict, whether queued or waiting
	var group []measure.Stored
	flush := func() error {
		defer func() { group = nil }()
		return w.queue(group)
	}
	for i, s := range waiting {
		if i == 0 || s.Link != waiting[i-1].Link {
			if last, err = measure.LastQueued(w.ctx, w.tx, s.Link); err != nil {
				return err
			}
		}
		if n := len(group); n > 0 && !follows(group[n-1].Record, s.Record) {
			if err := flush(); err != nil {
				return err
			}
		}
		if s.Planned > 0 {
			changed := s.Verdict != last.Verdict || !sameTarget(s.Record, last)
			last = s.Record
			if changed { // the API learns it at once
				if err := flush(); err != nil {
					return err
				}
				if err := w.queue([]measure.Stored{s}); err != nil {
					return err
				}
				continue
			}
		}
		group = append(group, s)
		if i+1 < len(waiting) && waiting[i+1].Link == s.Link {
			continue
		}
		if !w.groupOver(s.Record) {
			group = nil // until a next call
		} else if err := flush(); err != nil {
			return err
		}
	}
	return nil
}

// groupOver tells whether nothing can be added after the last window.
func (w writer) groupOver(last measure.Record) bool {
	end := last.Start.Truncate(groupEvery).Add(groupEvery)
	wait := end.Sub(w.now)
	return !last.End.Before(end) || wait <= -groupGrace || wait > groupEvery // the clock went back
}

func follows(a, b measure.Record) bool {
	return sameTarget(a, b) && a.End.Equal(b.Start) && a.Start.Truncate(groupEvery).Equal(b.Start.Truncate(groupEvery))
}

func sameTarget(a, b measure.Record) bool {
	return a.Link == b.Link && a.Path == b.Path && a.Protocol == b.Protocol && a.Target == b.Target
}

// queue adds one event for the group, none if no probe was planned.
func (w writer) queue(group []measure.Stored) error {
	var records []measure.Record
	planned := 0
	for _, s := range group {
		records, planned = append(records, s.Record), planned+s.Planned
	}
	if planned > 0 {
		r := records[0]
		if len(records) > 1 {
			r = measure.Merge(records)
		}
		if err := w.add(TypeLinkWindow, r); err != nil {
			return err
		}
	}
	return measure.MarkQueued(w.ctx, w.tx, group)
}
