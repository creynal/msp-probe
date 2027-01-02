package collect

import (
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
	"unsafe"
)

// reading returns what time.Now gives on a real machine: a wall clock, which
// may be set, and a monotonic one. No public function builds such a time, and
// time.Now leaves out the second one under synctest.
func reading(t *testing.T, wall time.Time, mono time.Duration) time.Time {
	t.Helper()
	since := wall.Sub(time.Date(1885, 1, 1, 0, 0, 0, 0, time.UTC))
	parts := struct {
		wall uint64
		ext  int64
		loc  *time.Location
	}{1<<63 | uint64(since/time.Second)<<30 | uint64(since%time.Second), int64(mono), nil}
	r := *(*time.Time)(unsafe.Pointer(&parts))
	if !r.Round(0).Equal(wall) || r.Add(-mono).Sub(r) != -mono || r == r.Round(0) {
		t.Fatalf("time.Time has changed: %v and %v give %v", wall, mono, r)
	}
	return r
}

// A machine without a battery-backed clock starts with the time of its last
// stop, then the network corrects it.
func TestLateClockAtStart(t *testing.T) {
	const late = -48 * time.Hour
	for _, c := range []struct {
		name      string
		uptime    time.Duration
		corrected time.Duration // when the time is set, 0 for never
		set       bool          // the system says that the time is right
		stop      time.Duration
		held      bool          // nothing written after 30 s
		offset    time.Duration // of the first dates written
	}{
		{name: "corrected", uptime: 15 * time.Second, corrected: 113 * time.Second, stop: 10 * time.Minute, held: true},
		{name: "offline", uptime: 15 * time.Second, stop: 10 * time.Minute, held: true, offset: late},
		{name: "stopped before", uptime: 15 * time.Second, stop: 40 * time.Second, held: true, offset: late},
		{name: "already set", uptime: 15 * time.Second, set: true, stop: time.Minute, offset: late},
		{name: "started long ago", uptime: time.Hour, stop: time.Minute, offset: late},
	} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var right atomic.Bool
				h := newHandle()
				l := newLab(t, only(h), "eth0")
				start := time.Now().Round(0)
				l.Now = func() time.Time {
					now := time.Now()
					if right.Load() {
						return reading(t, now, now.Sub(start))
					}
					return reading(t, now.Add(late), now.Sub(start))
				}
				uptime := int64(c.uptime / time.Second)
				l.MachineUptime, l.ClockSet = &uptime, func() bool { return c.set }
				wait := func(at time.Duration) { time.Sleep(time.Until(start.Add(at))) }
				l.start()
				wait(5 * time.Second)
				h.frames <- arp(1)
				wait(30 * time.Second)
				if c.held {
					l.wantWritten(0)
					if s := l.lastHealth(); len(s.Listened) != 0 {
						t.Errorf("listened written with an uncertain date: %+v", s.Listened)
					}
				} else {
					l.wantWritten(1)
				}
				if c.corrected > 0 {
					wait(c.corrected)
					right.Store(true)
					wait(c.corrected + time.Second)
					h.frames <- arp(2)
				}
				wait(c.stop)
				if c.stop > 5*time.Minute { // written without waiting for the stop
					l.mu.Lock()
					if len(l.written) == 0 {
						t.Error("still nothing written")
					}
					l.mu.Unlock()
				}
				if err := l.stop(); err != nil {
					t.Fatal(err)
				}
				if got, want := l.written[0].ObservedAt.Round(0), start.Add(5*time.Second+c.offset); !got.Equal(want) {
					t.Errorf("first observation at %v, want %v", got, want)
				}
				s := l.lastHealth()
				if want := start.Add(c.offset); !s.Service.StartedAt.Round(0).Equal(want) {
					t.Errorf("started at %v, want %v", s.Service.StartedAt, want)
				}
				if got := collectorOf(t, s, "capture:eth0").Since.Round(0); !got.Equal(start.Add(c.offset)) {
					t.Errorf("capture healthy since %v", got)
				}
				if c.corrected > 0 {
					if got, want := l.written[1].ObservedAt.Round(0), start.Add(c.corrected+time.Second); !got.Equal(want) {
						t.Errorf("second observation at %v, want %v", got, want)
					}
				}
				if len(s.Listened) != 1 || !s.Listened[0].Start.Round(0).Equal(start.Add(5*time.Second+c.offset)) {
					t.Errorf("listened = %+v", s.Listened)
				}
			})
		})
	}
}
