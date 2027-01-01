package measure

import (
	"sync"
	"time"
)

// Schedule plans probes at fixed UTC instants, so that the number expected
// in any period is known, whatever really happened.
type Schedule struct {
	Every time.Duration // whole milliseconds
	Phase time.Duration // shifts targets apart, in [0, Every)
}

// Next returns the first planned instant after t.
func (s Schedule) Next(t time.Time) time.Time {
	return time.UnixMilli(s.index(t.UnixMilli()+1)*s.Every.Milliseconds() + s.Phase.Milliseconds()).UTC()
}

// count returns the number of planned instants in [start, end).
func (s Schedule) count(start, end time.Time) int {
	return int(max(0, s.index(end.UnixMilli())-s.index(start.UnixMilli())))
}

// index returns the rank of the first planned instant at or after ms.
func (s Schedule) index(ms int64) int64 {
	every, ms := s.Every.Milliseconds(), ms-s.Phase.Milliseconds()
	rank := ms / every
	if ms%every > 0 {
		rank++
	}
	return rank
}

// Instant pairs the wall clock with a clock that never jumps. Comparing them
// reveals a correction of the former, or a suspension of the machine.
type Instant struct {
	Wall time.Time
	Mono time.Duration // since any fixed origin
}

// clockStep is the smallest correction treated as a jump. Below, it only
// shifts a boundary slightly.
const clockStep = 2 * time.Second

// Series groups the probes of one target into windows aligned on UTC. It is
// safe for concurrent use.
type Series struct {
	schedule Schedule
	grace    time.Duration // longest time between a planned instant and its result
	// active tells which windows to keep, nil for all. It never changes inside one.
	active func(time.Time) bool

	mu      sync.Mutex
	last    Instant
	current *window
	sealed  []*window // waiting for the last results
}

type window struct {
	start, end time.Time
	complete   bool
	results    []*Result
	readyAt    time.Duration // monotonic, once sealed
}

// Probe is a planned probe in progress.
type Probe struct{ result *Result }

// NewSeries starts observing at now, usually in the middle of a window.
func NewSeries(schedule Schedule, grace time.Duration, now Instant) *Series {
	return &Series{schedule: schedule, grace: grace, last: now, current: open(now.Wall)}
}

func open(at time.Time) *window {
	at = at.UTC().Round(0)
	start := at.Truncate(Window) // relative to year 1, hence aligned on UTC
	return &window{start: at, end: start.Add(Window), complete: at.Equal(start)}
}

// Begin registers the probe planned at a given instant, which may have just
// passed. The probe stays attached to its window even if the answer arrives
// after the end or after a clock change.
func (s *Series) Begin(planned time.Time, now Instant) Probe {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.advance(now)
	w := s.current
	if !w.holds(planned) {
		for _, old := range s.sealed {
			if old.holds(planned) {
				w = old // the latest one
			}
		}
	}
	r := new(Result)
	w.results = append(w.results, r)
	return Probe{r}
}

func (w *window) holds(t time.Time) bool { return !t.Before(w.start) && t.Before(w.end) }

// Finish records the result of a probe. After its window was returned by
// Collect, the result is ignored: the probe was counted as not done.
func (s *Series) Finish(p Probe, r Result) {
	s.mu.Lock()
	defer s.mu.Unlock()
	*p.result = r
}

// Collect returns the windows that are over and whose results are all in.
func (s *Series) Collect(now Instant) []Aggregate {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.advance(now)
	return s.take(func(w *window) bool { return now.Mono >= w.readyAt })
}

// Close returns everything left, the last window being incomplete.
func (s *Series) Close(now Instant) []Aggregate {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.advance(now)
	s.cut(now.Wall, now.Mono)
	return s.take(func(*window) bool { return true })
}

func (s *Series) take(ready func(*window) bool) []Aggregate {
	var done []Aggregate
	var waiting []*window
	for _, w := range s.sealed {
		if !ready(w) {
			waiting = append(waiting, w)
			continue
		}
		if s.active != nil && !s.active(w.start) {
			continue
		}
		results := make([]Result, len(w.results))
		for i, r := range w.results {
			results[i] = *r
		}
		done = append(done, summarize(w.start, w.end, w.complete, s.schedule.count(w.start, w.end), results))
	}
	s.sealed = waiting
	return done
}

// advance closes the windows that ended since the last call. If the wall
// clock jumped, the current window stops at the last known instant and a new
// one starts at the new time. The time in between, of uncertain date, is not
// covered: no missing probe is invented.
func (s *Series) advance(now Instant) {
	expected := s.last.Wall.Round(0).Add(now.Mono - s.last.Mono)
	if drift := now.Wall.Round(0).Sub(expected); drift.Abs() > clockStep {
		s.cut(s.last.Wall, s.last.Mono)
		s.current = open(now.Wall)
	} else {
		s.roll(now.Wall, now.Mono)
	}
	s.last = now
}

func (s *Series) roll(wall time.Time, mono time.Duration) {
	for !wall.Before(s.current.end) {
		end := s.current.end
		s.seal(mono - wall.Sub(end)) // when it really ended
		s.current = open(end)
	}
}

// cut ends the current window early.
func (s *Series) cut(wall time.Time, mono time.Duration) {
	w := s.current
	wall = wall.UTC().Round(0)
	if !wall.After(w.start) && len(w.results) == 0 {
		return // nothing was observed
	}
	if wall.Before(w.start) {
		wall = w.start
	}
	w.end, w.complete = wall, false
	s.seal(mono)
}

func (s *Series) seal(mono time.Duration) {
	s.current.readyAt = mono + s.grace
	s.sealed = append(s.sealed, s.current)
}
