package collect

import (
	"errors"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/creynal/msp-probe/internal/capture"
	"github.com/creynal/msp-probe/internal/health"
	"github.com/creynal/msp-probe/internal/inventory"
)

// Sink receives the results of an optional collector. It never blocks.
type Sink interface {
	Emit(o inventory.Observation)
	// Report states how the last round of a collector went. A nil error
	// means success, otherwise state tells how bad the failure is.
	Report(collector string, state health.State, err error)
}

// monitor gathers the health of the collectors until it is saved.
type monitor struct {
	now func() time.Time
	gap time.Duration // silence after which listening is no longer proven

	mu         sync.Mutex
	collectors map[string]*health.Collector
	current    map[string]*health.Listened
	closed     []health.Listened // finished periods not saved yet
	changed    bool              // a state worth saving soon
}

func newMonitor(now func() time.Time, gap time.Duration) *monitor {
	return &monitor{now: now, gap: gap, collectors: make(map[string]*health.Collector),
		current: make(map[string]*health.Listened), changed: true}
}

// Report implements part of Sink.
func (m *monitor) Report(name string, state health.State, err error) {
	at := m.now().UTC()
	cause := ""
	if err == nil {
		state = health.Healthy
	} else {
		cause = strings.ReplaceAll(err.Error(), "\n", " ; ")
		if errors.Is(err, capture.ErrPermission) {
			state = health.Denied
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	c := m.collectors[name]
	if c == nil {
		c = &health.Collector{Name: name}
		m.collectors[name] = c
	}
	if c.State != state || c.Cause != cause {
		c.State, c.Cause, c.Since = state, cause, at
		m.changed = true
	}
	// Opening an interface proves nothing: heard dates the success.
	if err == nil && !strings.HasPrefix(name, health.CapturePrefix) {
		c.LastSuccess = &at
	}
}

// heard records that a frame arrived. An open interface is not enough: an
// unplugged cable raises no error, and the silence of the devices would
// then be mistaken for their absence.
func (m *monitor) heard(segment string) {
	at := m.now().UTC().Round(0) // wall clock: a correction starts a new period
	m.mu.Lock()
	defer m.mu.Unlock()
	if c := m.collectors[health.CapturePrefix+segment]; c != nil {
		c.LastSuccess = &at
	}
	p := m.current[segment]
	if p != nil && !at.Before(p.End) && at.Sub(p.End) <= m.gap {
		p.End = at
		return
	}
	if p != nil {
		m.closed = append(m.closed, *p)
	}
	m.current[segment] = &health.Listened{Segment: segment, Interval: inventory.Interval{Start: at, End: at}}
}

// snapshot returns what to save and the function to call once saved. If
// saving fails, the caller must call touch.
func (m *monitor) snapshot() ([]health.Collector, []health.Listened, func()) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var collectors []health.Collector
	for _, name := range slices.Sorted(maps.Keys(m.collectors)) {
		collectors = append(collectors, *m.collectors[name])
	}
	listened := slices.Clone(m.closed)
	for _, segment := range slices.Sorted(maps.Keys(m.current)) {
		listened = append(listened, *m.current[segment])
	}
	saved := len(m.closed)
	m.changed = false
	return collectors, listened, func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		m.closed = slices.Delete(m.closed, 0, saved)
	}
}

func (m *monitor) pending() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.changed
}

func (m *monitor) touch() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.changed = true
}
