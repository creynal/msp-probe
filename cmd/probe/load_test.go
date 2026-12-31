package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/creynal/msp-probe/internal/capture"
	"github.com/creynal/msp-probe/internal/config"
)

// crowdHandle plays a site: every device speaks in turn, at a steady rate.
type crowdHandle struct {
	devices int
	pause   time.Duration
	arp     []byte
	mdns    []byte
	sent    int
	closed  chan struct{}
}

func (h *crowdHandle) Read(b []byte) (int, error) {
	select {
	case <-h.closed:
		return 0, io.ErrClosedPipe
	case <-time.After(h.pause):
	}
	i := h.sent % h.devices
	frame := h.arp
	if i%4 == 0 && h.sent/h.devices%2 == 1 { // a quarter also announce services
		frame = h.mdns
	}
	h.sent++
	n := copy(b, frame)
	id := binary.BigEndian.AppendUint16(nil, uint16(i))
	copy(b, bytes.ReplaceAll(b[:n], []byte{0, 0x11, 0x22, 0, 0, 0x0b}, append([]byte{0, 0x11, 0x22, 0x77}, id...)))
	copy(b, bytes.ReplaceAll(b[:n], []byte{192, 168, 1, 20}, append([]byte{192, 168}, id...)))
	return n, nil
}
func (h *crowdHandle) Lost() (uint64, error) { return 0, nil }
func (h *crowdHandle) MAC() net.HardwareAddr { return net.HardwareAddr{0, 0x11, 0x22, 0, 0, 0xfe} }
func (h *crowdHandle) Close() error          { close(h.closed); return nil }

// TestLoad measures the service with a busy site. It only runs on request:
//
//	PROBE_LOAD=5m go test -count=1 -v -run TestLoad ./cmd/probe
//
// One frame comes every 10 ms, or every PROBE_LOAD_PAUSE.
//
// The API is unreachable, so that the queue grows as during an outage. The
// real capture and tsnet are not included.
func TestLoad(t *testing.T) {
	span, err := time.ParseDuration(os.Getenv("PROBE_LOAD"))
	if err != nil {
		t.Skip("PROBE_LOAD not set: load not measured")
	}
	devices, pause := 1000, 10*time.Millisecond
	if v := os.Getenv("PROBE_LOAD_PAUSE"); v != "" {
		if pause, err = time.ParseDuration(v); err != nil {
			t.Fatal(err)
		}
	}
	h := &crowdHandle{devices: devices, pause: pause, closed: make(chan struct{})}
	for _, f := range readFrames(t, filepath.Join(boxDir, "frames.txt")) {
		if bytes.Equal(f.frame[6:12], []byte{0, 0x11, 0x22, 0, 0, 0x0b}) {
			if f.frame[12] == 8 && f.frame[13] == 6 {
				h.arp = f.frame
			} else {
				h.mdns = f.frame
			}
		}
	}
	dir := t.TempDir()
	token := filepath.Join(dir, "token")
	if err := os.WriteFile(token, []byte("synthetic-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Parse(fmt.Appendf(nil, `mode = "sync"
[storage]
state_dir = %q
[inventory]
interfaces = ["eth0"]
segments = ["192.168.0.0/22"]
[sync]
host = "ingest.example.ts.net"
customer = "acme"
site = "headquarters"
token_file = %q
`, filepath.Join(dir, "state"), token))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error)
	go func() {
		done <- observe(ctx, cfg, slog.New(slog.DiscardHandler), func(string) (capture.Handle, error) { return h, nil },
			func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("no network") })
	}()

	measure := func(what string, wait time.Duration) (memory, peak int64) {
		cpu, written, start := cpuTime(t), field(t, "/proc/self/io", "write_bytes:"), time.Now()
		time.Sleep(wait)
		elapsed := time.Since(start)
		memory, peak = field(t, "/proc/self/status", "VmRSS:")/1024, field(t, "/proc/self/status", "VmHWM:")/1024
		t.Logf("%s, %v: CPU %.2f%% of a core, memory %d MB, peak %d MB, %.1f MB written per hour", what, wait,
			100*float64(cpuTime(t)-cpu)/float64(elapsed), memory, peak, float64(field(t, "/proc/self/io", "write_bytes:")-written)/1e6*float64(time.Hour)/float64(elapsed))
		return memory, peak
	}
	measure("discovery", max(30*time.Second, time.Duration(devices)*pause*3/2))
	_, peak := measure("steady state", span)
	s, err := readStatus(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	known := 0
	for _, n := range s.Devices {
		known += n
	}
	size := int64(0)
	files, _ := filepath.Glob(filepath.Join(cfg.Storage.StateDir, "*.db*"))
	for _, f := range files {
		if info, err := os.Stat(f); err == nil {
			size += info.Size()
		}
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	t.Logf("%d frames, %d devices, %d events queued, database %.1f MB", h.sent, known, s.Sync.Queue.Pending, float64(size)/1e6)
	if known != devices || peak > 128 {
		t.Errorf("%d devices, peak %d MB", known, peak)
	}
}

func cpuTime(t *testing.T) time.Duration {
	t.Helper()
	var u syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &u); err != nil {
		t.Fatal(err)
	}
	return time.Duration(u.Utime.Nano() + u.Stime.Nano())
}

func field(t *testing.T, path, name string) int64 {
	t.Helper()
	text, err := os.ReadFile(path)
	if err != nil {
		t.Skip("Linux-only measurement")
	}
	for line := range strings.Lines(string(text)) {
		if value, ok := strings.CutPrefix(line, name); ok {
			n, _ := strconv.ParseInt(strings.Fields(value)[0], 10, 64)
			return n
		}
	}
	t.Fatalf("%s absent", name)
	return 0
}
