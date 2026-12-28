package collect

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/creynal/msp-probe/internal/capture"
	"github.com/creynal/msp-probe/internal/health"
	"github.com/creynal/msp-probe/internal/inventory"
	"github.com/creynal/msp-probe/internal/measure"
)

// arp builds an announcement from 00:11:22:00:00:<id>, IP 192.168.1.<id>.
func arp(id byte) []byte {
	mac := []byte{0, 0x11, 0x22, 0, 0, id}
	f := append(bytes.Repeat([]byte{0xff}, 6), mac...)
	f = append(f, 8, 6, 0, 1, 8, 0, 6, 4, 0, 1)
	f = append(append(f, mac...), 192, 168, 1, id)
	return append(f, 0, 0, 0, 0, 0, 0, 192, 168, 1, id)
}

type fakeHandle struct {
	frames chan []byte
	fail   chan error
	closed chan struct{}
	once   sync.Once
	lost   uint64
}

func newHandle() *fakeHandle {
	return &fakeHandle{frames: make(chan []byte), fail: make(chan error, 1), closed: make(chan struct{})}
}

func (h *fakeHandle) Read(b []byte) (int, error) {
	select {
	case f := <-h.frames:
		return copy(b, f), nil
	case err := <-h.fail:
		return 0, err
	case <-h.closed:
		return 0, io.ErrClosedPipe
	}
}
func (h *fakeHandle) Lost() (uint64, error) { n := h.lost; h.lost = 0; return n, nil }
func (h *fakeHandle) MAC() net.HardwareAddr { return net.HardwareAddr{0, 0x11, 0x22, 0, 0, 0xfe} }
func (h *fakeHandle) Close() error          { h.once.Do(func() { close(h.closed) }); return nil }

type lab struct {
	Listener
	t       *testing.T
	log     bytes.Buffer
	mu      sync.Mutex // protects the fields below
	written []inventory.Observation
	health  []health.Snapshot
	links   []measure.Record
	fail    error
	cancel  context.CancelFunc
	done    chan error
}

func newLab(t *testing.T, open func(string) (capture.Handle, error), interfaces ...string) *lab {
	l := &lab{t: t, done: make(chan error, 1)}
	l.Listener = Listener{
		Interfaces: interfaces, RecentAfter: 15 * time.Minute, Open: open, Now: time.Now,
		Log: slog.New(slog.NewTextHandler(&l.log, nil)),
		Write: func(ctx context.Context, b Batch) error {
			l.mu.Lock()
			defer l.mu.Unlock()
			if l.fail != nil {
				return l.fail
			}
			l.written = append(l.written, b.Observations...)
			l.health = append(l.health, b.Health)
			l.links = append(l.links, b.Links...)
			return ctx.Err()
		},
	}
	return l
}

func (l *lab) start() {
	ctx, cancel := context.WithCancel(l.t.Context())
	l.cancel = cancel
	go func() { l.done <- l.Run(ctx) }()
	synctest.Wait()
}

func (l *lab) setFailure(err error) { l.mu.Lock(); l.fail = err; l.mu.Unlock() }

func (l *lab) stop() error { l.cancel(); return <-l.done }

func (l *lab) wantWritten(n int) {
	l.t.Helper()
	synctest.Wait()
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.written) != n {
		l.t.Fatalf("%d observations written, want %d: %+v", len(l.written), n, l.written)
	}
}

func only(h capture.Handle) func(string) (capture.Handle, error) {
	return func(string) (capture.Handle, error) { return h, nil }
}

func TestRepeatedFramesAreGrouped(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newHandle()
		l := newLab(t, only(h), "eth0")
		l.start()
		start := time.Now()
		for range 5 { // 4 s
			h.frames <- arp(1)
			time.Sleep(time.Second)
		}
		h.frames <- arp(0xfe) // this host
		h.frames <- []byte{1} // malformed
		l.wantWritten(0)
		time.Sleep(flushEvery)
		l.wantWritten(2) // first and latest sightings
		if a, b := l.written[0].ObservedAt, l.written[1].ObservedAt; !a.Equal(start) || !b.Equal(start.Add(4*time.Second)) {
			t.Errorf("dates %v and %v", a, b)
		}

		// Seen every 10 s: confirmed once per refresh period, not 30 times.
		for range 30 {
			h.frames <- arp(1)
			time.Sleep(10 * time.Second)
		}
		l.wantWritten(3)
		h.frames <- arp(2) // a new device does not wait
		time.Sleep(flushEvery)
		l.wantWritten(4)

		// The latest sightings are saved on shutdown.
		h.frames <- arp(1)
		if err := l.stop(); err != nil {
			t.Fatal(err)
		}
		if n := len(l.written); n != 5 || l.written[4].MAC != "00:11:22:00:00:01" {
			t.Errorf("%d observations after shutdown", n)
		}
		if !strings.Contains(l.log.String(), "refusées=1 perdues=0") {
			t.Errorf("log = %s", &l.log)
		}
	})
}

func TestMissingPermission(t *testing.T) {
	first := newHandle()
	l := newLab(t, func(name string) (capture.Handle, error) {
		if name == "eth0" {
			return first, nil
		}
		return nil, capture.ErrPermission
	}, "eth0", "eth1")
	if err := l.Run(t.Context()); !errors.Is(err, capture.ErrPermission) {
		t.Errorf("error = %v", err)
	}
	select {
	case <-first.closed:
	default:
		t.Error("the first interface was left open")
	}
}

func TestInterfaceFailureIsIsolated(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		healthy, before, after := newHandle(), newHandle(), newHandle()
		attempts := 0
		l := newLab(t, func(name string) (capture.Handle, error) {
			if name == "eth0" {
				return healthy, nil
			}
			attempts++
			switch {
			case attempts == 1:
				return before, nil
			case attempts < 5:
				return nil, errors.New("interface inactive")
			}
			return after, nil
		}, "eth0", "eth1")
		l.start()
		before.fail <- errors.New("network is down")
		synctest.Wait()
		healthy.frames <- arp(1)
		time.Sleep(4*retryAfter + time.Millisecond)
		synctest.Wait()
		select {
		case <-before.closed:
		default:
			t.Error("the failed handle was left open")
		}
		after.frames <- arp(2)
		time.Sleep(flushEvery)
		l.wantWritten(2)
		if err := l.stop(); err != nil {
			t.Fatal(err)
		}
		if n := strings.Count(l.log.String(), "écoute indisponible"); n != 2 { // one per cause
			t.Errorf("%d warnings, want 2:\n%s", n, &l.log)
		}
		if l.written[1].Segment != "eth1" {
			t.Errorf("segment = %q", l.written[1].Segment)
		}
	})
}

func TestFailedWriteIsRetried(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newHandle()
		l := newLab(t, only(h), "eth0")
		l.setFailure(errors.New("disk full"))
		l.start()
		h.frames <- arp(1)
		time.Sleep(3 * flushEvery)
		l.wantWritten(0)
		l.setFailure(nil)
		time.Sleep(flushEvery)
		l.wantWritten(1)
		if n := strings.Count(l.log.String(), "enregistrement impossible"); n != 1 {
			t.Errorf("%d errors logged, want 1", n)
		}

		// A failure during shutdown is not hidden.
		h.frames <- arp(2)
		synctest.Wait()
		l.setFailure(errors.New("disk full"))
		if err := l.stop(); err == nil {
			t.Error("shutdown hid a failed write")
		}
	})
}

func TestLossesAreReported(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newHandle()
		h.lost = 7
		l := newLab(t, only(h), "eth0")
		l.start()
		time.Sleep(reportEvery)
		h.frames <- arp(1)
		time.Sleep(flushEvery)
		synctest.Wait()
		if !strings.Contains(l.log.String(), "noyau=7") {
			t.Errorf("log = %s", &l.log)
		}
		l.stop()
	})
}

func TestRecorderIsBounded(t *testing.T) {
	r := newRecorder(time.Minute, 2)
	now := time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC)
	add := func(mac string) { r.add(inventory.Observation{MAC: mac, ObservedAt: now}) }
	add("a")
	add("b")
	add("c")
	if r.dropped != 1 || len(r.entries) != 2 {
		t.Fatalf("dropped %d, kept %d", r.dropped, len(r.entries))
	}
	_, done := r.due(now, false)
	done()
	now = now.Add(time.Minute)
	if list, _ := r.due(now, false); len(list) != 0 || len(r.entries) != 0 {
		t.Errorf("%d due, %d kept once silent", len(list), len(r.entries))
	}
	add("c")
	if list, _ := r.due(now, false); len(list) != 1 {
		t.Error("a freed place was not reused")
	}
}
