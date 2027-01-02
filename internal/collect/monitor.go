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
	"github.com/creynal/msp-probe/internal/measure"
)

// Sink receives the results of an optional collector. It never blocks.
type Sink interface {
	Emit(o inventory.Observation)
	// Report states how the last round of a collector went. A nil error
	// means success, otherwise state tells how bad the failure is.
	Report(collector string, state health.State, err error)
	// Measure hands over a finished window of a link.
	Measure(r measure.Record)
	// Sample hands over a reading of a managed device.
	Sample(s measure.Sample)
	// Download hands over the result of a throughput test.
	Download(d measure.Download)
}

// monitor gathers the health of the collectors until it is saved.
type monitor struct {
	now func() time.Time
	gap time.Duration // silence after which listening is no longer proven

	mu         sync.Mutex
	collectors map[string]*health.Collector
	current    map[string]*health.Listened
	closed     []health.Listened // finished periods not saved yet
	links      backlog[measure.Record]
	samples    backlog[measure.Sample]
	downloads  backlog[measure.Download]
	changed    bool // something worth saving soon
	held       bool // the clock may be wrong: see release
}

func newMonitor(now func() time.Time, gap time.Duration) *monitor {
	return &monitor{now: now, gap: gap, collectors: make(map[string]*health.Collector),
		current: make(map[string]*health.Listened), changed: true}
}

// Report implements part of Sink.
func (m *monitor) Report(name string, state health.State, err error) {
	now := m.now()
	cause, message := health.CodeOf(err), ""
	if err == nil {
		state = health.Healthy
	} else {
		message = strings.ReplaceAll(err.Error(), "\n", " ; ")
		if errors.Is(err, capture.ErrPermission) {
			state = health.Denied
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	at := m.date(now)
	c := m.collectors[name]
	if c == nil {
		c = &health.Collector{Name: name}
		m.collectors[name] = c
	}
	if c.State != state || c.Cause != cause {
		c.State, c.Cause, c.Since = state, cause, at
		m.changed = true
	}
	if c.Message != message {
		c.Message = message
		m.changed = true
	}
	// Opening an interface proves nothing: heard dates the success.
	if err == nil && !strings.HasPrefix(name, health.CapturePrefix) {
		c.LastSuccess = &at
	}
}

// What is kept while the database cannot be written: half a day with ten
// links, or a day with one device.
const (
	maxLinks     = 1500
	maxSamples   = 300
	maxDownloads = 100
)

// backlog holds results not saved yet, oldest first.
type backlog[T any] struct {
	list []T
	lost uint64
}

func (b *backlog[T]) add(v T, limit int) {
	if len(b.list) == limit {
		b.list = slices.Delete(b.list, 0, 1)
		b.lost++
	}
	b.list = append(b.list, v)
}

// pending returns what to save and the function to call once saved. The
// lock must be held for both.
func (b *backlog[T]) pending() ([]T, func()) {
	list, lost := slices.Clone(b.list), b.lost
	return list, func() {
		// Some may have been dropped meanwhile.
		b.list = slices.Delete(b.list, 0, max(0, len(list)-int(b.lost-lost)))
	}
}

// Measure implements part of Sink.
func (m *monitor) Measure(r measure.Record) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.links.add(r, maxLinks)
	m.changed = true
}

// Sample implements part of Sink.
func (m *monitor) Sample(s measure.Sample) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.samples.add(s, maxSamples)
	m.changed = true
}

// Download implements part of Sink.
func (m *monitor) Download(d measure.Download) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.downloads.add(d, maxDownloads)
	m.changed = true
}

// measured returns the results to save and the function to call once saved.
func (m *monitor) measured() ([]measure.Record, []measure.Sample, []measure.Download, func()) {
	m.mu.Lock()
	defer m.mu.Unlock()
	links, linksDone := m.links.pending()
	samples, samplesDone := m.samples.pending()
	downloads, downloadsDone := m.downloads.pending()
	return links, samples, downloads, func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		linksDone()
		samplesDone()
		downloadsDone()
	}
}

// date keeps the monotonic clock only while it is needed to date again. The
// lock must be held.
func (m *monitor) date(t time.Time) time.Time {
	if m.held {
		return t
	}
	return t.UTC()
}

// heard records that a frame arrived. An open interface is not enough: an
// unplugged cable raises no error, and the silence of the devices would
// then be mistaken for their absence.
func (m *monitor) heard(segment string) {
	now := m.now()
	m.mu.Lock()
	defer m.mu.Unlock()
	at := m.date(now) // wall clock: a correction starts a new period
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
		c := *m.collectors[name]
		c.Since = c.Since.UTC()
		if c.LastSuccess != nil {
			at := c.LastSuccess.UTC()
			c.LastSuccess = &at
		}
		collectors = append(collectors, c)
	}
	if m.held {
		m.changed = false
		return collectors, nil, func() {}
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
