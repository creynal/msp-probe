// Package collect turns captured frames into stored observations.
package collect

import (
	"cmp"
	"fmt"
	"slices"
	"strconv"
	"time"

	"github.com/creynal/msp-probe/internal/inventory"
)

// recorder groups repeated observations to spare the storage. A new fact is
// due at once; a known one is only confirmed once per refresh period.
type recorder struct {
	refresh time.Duration
	limit   int
	entries map[string]*entry
	order   uint64
	dropped uint64 // new facts refused because the table was full
}

type entry struct {
	inventory.Observation           // latest sighting
	order                 uint64    // of the latest sighting
	first                 time.Time // earliest sighting not written yet
	written               time.Time // sighting last written, zero if none
}

func newRecorder(refresh time.Duration, limit int) *recorder {
	return &recorder{refresh: refresh, limit: limit, entries: make(map[string]*entry)}
}

func (r *recorder) add(o inventory.Observation) {
	key := factKey(o)
	e, known := r.entries[key]
	if !known {
		if len(r.entries) >= r.limit {
			r.dropped++
			return
		}
		e = &entry{first: o.ObservedAt}
		r.entries[key] = e
	}
	r.order++
	e.Observation, e.order = o, r.order
}

// factKey identifies an observation regardless of its date.
func factKey(o inventory.Observation) string {
	if len(o.ExternalIDs)+len(o.Attributes)+len(o.Services) == 0 && o.Attempt == (inventory.Attempt{}) {
		// The bulk of the traffic, on every frame: worth a shorter way.
		b := append(strconv.AppendInt(make([]byte, 0, 128), int64(o.Kind), 10), ' ')
		for _, s := range []string{o.Source, o.Segment, o.MAC} {
			b = append(strconv.AppendQuote(b, s), ' ')
		}
		for _, ip := range o.IPs {
			b = append(ip.AppendTo(b), ' ')
		}
		return string(b)
	}
	o.ObservedAt = time.Time{}
	return fmt.Sprintf("%#v", o) // maps are printed in key order
}

func (e *entry) pending() bool { return e.written.IsZero() || e.ObservedAt.After(e.written) }

// due returns what to write, in order of arrival, and the function to call
// once it is written. A new fact seen several times yields both its first
// and latest sightings.
func (r *recorder) due(now time.Time, all bool) ([]inventory.Observation, func()) {
	var selected []*entry
	for key, e := range r.entries {
		switch {
		case e.pending() && (all || e.written.IsZero() || now.Sub(e.written) >= r.refresh):
			selected = append(selected, e)
		case !e.pending() && now.Sub(e.written) >= r.refresh:
			delete(r.entries, key) // written and silent: nothing to remember
		}
	}
	slices.SortFunc(selected, func(a, b *entry) int { return cmp.Compare(a.order, b.order) })
	var list []inventory.Observation
	for _, e := range selected {
		if e.written.IsZero() && e.first.Before(e.ObservedAt) {
			first := e.Observation
			first.ObservedAt = e.first
			list = append(list, first)
		}
		list = append(list, e.Observation)
	}
	// Devices are created in the order in which they appeared.
	slices.SortStableFunc(list, func(a, b inventory.Observation) int { return a.ObservedAt.Compare(b.ObservedAt) })
	return list, func() {
		for _, e := range selected {
			e.written = e.ObservedAt
		}
	}
}
