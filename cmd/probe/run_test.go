package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"github.com/creynal/msp-probe/internal/outbox"
	"io"
	"log/slog"
	"net"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/creynal/msp-probe/internal/capture"
	"github.com/creynal/msp-probe/internal/config"
	"github.com/creynal/msp-probe/internal/ingesttest"
	"github.com/creynal/msp-probe/internal/store"
	"github.com/creynal/msp-probe/internal/syncer"
)

// replayHandle delivers frames, then ends the service.
type replayHandle struct {
	frames []sighting
	end    context.CancelFunc
	closed chan struct{}
}

func (h *replayHandle) Read(b []byte) (int, error) {
	if len(h.frames) == 0 {
		h.end()
		<-h.closed
		return 0, io.ErrClosedPipe
	}
	n := copy(b, h.frames[0].frame)
	h.frames = h.frames[1:]
	return n, nil
}
func (h *replayHandle) Lost() (uint64, error) { return 0, nil }
func (h *replayHandle) MAC() net.HardwareAddr { return net.HardwareAddr{0, 0x11, 0x22, 0, 0, 0xfe} }
func (h *replayHandle) Close() error          { close(h.closed); return nil }

// TestObserveSavesOnShutdown stops the service right after the last frame.
func TestObserveSavesOnShutdown(t *testing.T) {
	cfg := config.Config{
		Storage:   config.Storage{StateDir: filepath.Join(t.TempDir(), "state"), MaxMegabytes: 500},
		Inventory: config.Inventory{Interfaces: []string{"eth0"}, RecentAfter: config.Duration{Duration: 15 * time.Minute}},
	}
	ctx, cancel := context.WithCancel(t.Context())
	h := &replayHandle{frames: readFrames(t, filepath.Join(boxDir, "frames.txt")), end: cancel, closed: make(chan struct{})}
	if err := observe(ctx, cfg, slog.New(slog.DiscardHandler), func(string) (capture.Handle, error) { return h, nil }, nil); err != nil {
		t.Fatal(err)
	}
	text, err := inventoryDocument(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(text, `"uuid"`); n != 9 {
		t.Errorf("%d devices saved, want 9", n)
	}
}

// quietHandle delivers frames, then nothing until it is closed.
type quietHandle struct{ replayHandle }

func (h *quietHandle) Read(b []byte) (int, error) {
	if len(h.frames) == 0 {
		<-h.closed
		return 0, io.ErrClosedPipe
	}
	return h.replayHandle.Read(b)
}

// TestObserveSynchronizes runs the whole service against the local server,
// first with the real transport before its enrolment, which must not emit
// anything, then with a working one.
func TestObserveSynchronizes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		setClock(t, time.Now())
		clock = time.Now
		state := filepath.Join(t.TempDir(), "state")
		s, err := store.Open(t.Context(), state, clock)
		if err != nil {
			t.Fatal(err)
		}
		api := ingesttest.NewServer(t, s.Probe().UUID, false)
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		cfg := config.Config{Mode: config.ModeSync, Storage: config.Storage{StateDir: state, MaxMegabytes: 500},
			Inventory: config.Inventory{Interfaces: []string{"eth0"}, RecentAfter: config.Duration{Duration: 15 * time.Minute}},
			Sync:      config.Sync{Host: ingesttest.Host, Customer: ingesttest.Customer, Site: ingesttest.Site, TokenFile: api.File("token"), CAFile: api.File("ca.pem")}}
		serve := func(frames []sighting, dial syncer.Dialer, check func(*status)) {
			t.Helper()
			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan error)
			h := &quietHandle{replayHandle{frames: frames, closed: make(chan struct{})}}
			go func() {
				done <- observe(ctx, cfg, slog.New(slog.DiscardHandler), func(string) (capture.Handle, error) { return h, nil }, dial)
			}()
			time.Sleep(7 * time.Minute)
			synctest.Wait()
			got, err := readStatus(t.Context(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			check(got)
			cancel()
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		}
		serve(readFrames(t, filepath.Join(boxDir, "frames.txt")), nil, func(s *status) {
			if s.Healthy || !s.Sync.Enabled || s.Sync.Last != nil || s.Sync.Queue.Pending < 9 ||
				!strings.Contains(s.text(), "sync: access denied (probe not enrolled, enrollment key expected)") || !strings.Contains(s.text(), "never succeeded") {
				t.Errorf("without transport:\n%s", s.text())
			}
		})
		// The stop waits in the queue, and tells how long the machine had run.
		if s, err = store.Open(t.Context(), state, clock); err != nil {
			t.Fatal(err)
		}
		var last outbox.Health
		if err := s.Update(t.Context(), func(tx *sql.Tx) error {
			b, err := outbox.Next(t.Context(), tx, s.Probe().UUID, clock(), outbox.MaxEvents)
			if err != nil {
				return err
			}
			return json.Unmarshal(b.Events[len(b.Events)-1].Data, &last)
		}); err != nil {
			t.Fatal(err)
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		if last.Service.StoppedAt == nil || (last.Service.MachineUptime == nil) != (runtime.GOOS != "linux") {
			t.Errorf("last event: %+v", last.Service)
		}
		// Waiting for a person in the API is not a problem of the probe.
		cfg.Sync.Site = "not-approved-yet"
		serve(nil, api.Dial, func(s *status) {
			if strings.Contains(s.text(), "  - sync") || s.Sync.Last != nil || s.Sync.Queue.Pending < 9 || !strings.Contains(s.text(), "Sync: waiting for approval in the API, ") ||
				s.Sync.customer != ingesttest.Customer || s.Sync.site != "not-approved-yet" {
				t.Errorf("before the approval:\n%s", s.text())
			}
		})
		cfg.Sync.Site = ingesttest.Site
		serve(nil, api.Dial, func(s *status) {
			if s.Sync.Last == nil || !strings.Contains(s.text(), "sync: healthy") || !strings.Contains(s.text(), "Sync: last success") {
				t.Errorf("with a transport:\n%s", s.text())
			}
		})
		api.View(func(r *ingesttest.Receiver) {
			if len(r.Devices) != 9 || len(r.New) != 8 || // one is only known by its lease
				r.Health.Service.StartedAt.IsZero() {
				t.Errorf("received %d devices, %d new", len(r.Devices), len(r.New))
			}
		})
	})
}
