package collect

import "time"

// A machine without a battery-backed clock, e.g. a Raspberry Pi, starts with
// the time of its last stop until the network gives the right one. What is
// observed in between waits in memory, to be dated again once the time is set.
const (
	holdFor = 5 * time.Minute // then written anyway: the site may be offline
	// bootedWithin is the age of a machine whose time may not be set yet.
	bootedWithin = 10 * time.Minute
	// clockStep is the smallest correction taken for the awaited one.
	clockStep = 2 * time.Second
)

// redate returns the instant t according to the present clock. now and t both
// carry the monotonic clock if they were read by this process and not converted
// since, even by UTC. A date that comes from elsewhere, e.g. from a file, has
// none and is not changed.
func redate(t, now time.Time) time.Time { return now.Add(-now.Sub(t)).UTC() }

// correction tells by how much the clock was set between start and now.
func correction(start, now time.Time) time.Duration {
	return redate(start, now).Round(0).Sub(start.Round(0))
}

// hold reports whether the dates are still uncertain.
func (s *session) hold(now time.Time) bool {
	return correction(s.started, now).Abs() < clockStep && now.Sub(s.started) < holdFor &&
		(s.ClockSet == nil || !s.ClockSet())
}

// release dates again what was observed since the start.
func (s *session) release(r *recorder, now time.Time) {
	if by := correction(s.started, now); by.Abs() >= clockStep {
		s.Log.Info("clock set after the start, first observations dated again", "correction", by.Round(time.Second))
	}
	s.started = redate(s.started, now)
	r.redate(now)
	s.monitor.release(now)
}

func (r *recorder) redate(now time.Time) {
	for _, e := range r.entries {
		e.first, e.ObservedAt = redate(e.first, now), redate(e.ObservedAt, now)
	}
}

func (m *monitor) release(now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.held = false
	for _, c := range m.collectors {
		c.Since = redate(c.Since, now)
		if c.LastSuccess != nil {
			at := redate(*c.LastSuccess, now) // the former may be in use
			c.LastSuccess = &at
		}
	}
	for i, p := range m.closed {
		m.closed[i].Start, m.closed[i].End = redate(p.Start, now), redate(p.End, now)
	}
	for _, p := range m.current {
		p.Start, p.End = redate(p.Start, now), redate(p.End, now)
	}
	m.changed = true
}
