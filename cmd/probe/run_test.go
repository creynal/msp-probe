package main

import (
	"context"
	"io"
	"log/slog"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/creynal/msp-probe/internal/capture"
	"github.com/creynal/msp-probe/internal/config"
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
		Storage:   config.Storage{StateDir: filepath.Join(t.TempDir(), "state")},
		Inventory: config.Inventory{Interfaces: []string{"eth0"}, RecentAfter: config.Duration{Duration: 15 * time.Minute}},
	}
	ctx, cancel := context.WithCancel(t.Context())
	h := &replayHandle{frames: readFrames(t, filepath.Join(boxDir, "frames.txt")), end: cancel, closed: make(chan struct{})}
	if err := observe(ctx, cfg, slog.New(slog.DiscardHandler), func(string) (capture.Handle, error) { return h, nil }); err != nil {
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
