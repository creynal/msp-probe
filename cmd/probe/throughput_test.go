package main

import (
	"context"
	"fmt"
	"log/slog"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/creynal/msp-probe/internal/capture"
	"github.com/creynal/msp-probe/internal/config"
	"github.com/creynal/msp-probe/internal/measure"
)

// TestObserveThroughput runs the whole service. The absent interface keeps
// anything from being sent.
func TestObserveThroughput(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		setClock(t, time.Now())
		clock = time.Now
		serve := func(section string) *status {
			t.Helper()
			cfg, err := config.Parse(fmt.Appendf(nil, "mode = \"local\"\n[storage]\nstate_dir = %q\n[inventory]\ninterfaces = [\"eth0\"]\nsegments = [\"192.168.1.0/24\"]\nexclusions = [\"192.168.1.9\"]\n%s",
				filepath.Join(t.TempDir(), "state"), section))
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan error)
			h := &quietHandle{replayHandle{closed: make(chan struct{})}}
			go func() {
				done <- observe(ctx, cfg, slog.New(slog.DiscardHandler), func(string) (capture.Handle, error) { return h, nil }, nil)
			}()
			time.Sleep(67 * time.Minute)
			synctest.Wait()
			s, err := readStatus(t.Context(), cfg)
			cancel()
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			if err != nil {
				t.Fatal(err)
			}
			return s
		}
		if s := serve(""); len(s.Throughput) != 0 || strings.Contains(s.text(), "hroughput") {
			t.Errorf("a test by default:\n%s", s.text())
		}
		s := serve("[[throughput]]\nname = \"a\"\npath = \"lan\"\ntarget = \"https://192.168.1.8:1/f\"\ninterface = \"absent0\"\n")
		if s.Healthy || s.Throughput[0].Last == nil || s.Throughput[0].Last.Cause != measure.CauseInterface || s.Throughput[0].Last.At.IsZero() ||
			!strings.Contains(s.text(), "throughput a: unreachable (interface missing or down)") {
			t.Errorf("absent interface:\n%s", s.text())
		}
	})
}

func TestDownloadTargets(t *testing.T) {
	cfg, err := config.Load("../../examples/throughput.toml")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Throughput[0].Interface = "wg0"
	want := measure.DownloadTarget{Name: "internet", Path: "internet", URL: "https://speed.example.com/100MB.bin", Interface: "wg0",
		Every: 24 * time.Hour, MaxBytes: 50_000_000, MaxDuration: 10 * time.Second}
	if got := downloads(cfg); len(got) != 1 || !reflect.DeepEqual(got[0], want) {
		t.Errorf("targets = %+v", got)
	}
	if text := messages(limits(cfg)); !strings.Contains(text, "Throughput (internet): up to 50 MB received per day") {
		t.Errorf("limits:\n%s", text)
	}
}
