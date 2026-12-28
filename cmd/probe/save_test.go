package main

import (
	"database/sql"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/creynal/msp-probe/internal/collect"
	"github.com/creynal/msp-probe/internal/config"
	"github.com/creynal/msp-probe/internal/health"
	"github.com/creynal/msp-probe/internal/inventory"
	"github.com/creynal/msp-probe/internal/measure"
	"github.com/creynal/msp-probe/internal/outbox"
	"github.com/creynal/msp-probe/internal/store"
)

// The queue is fed by the same transaction as the rest, except in local mode.
func TestSaveFeedsTheQueue(t *testing.T) {
	now := time.Date(2026, 1, 2, 8, 0, 0, 0, time.UTC)
	setClock(t, now)
	for mode, want := range map[string]outbox.Counts{config.ModeLocal: {}, config.ModeSync: {Pending: 5}} { // novelty, link, reading, health, snapshot
		cfg := config.Config{Mode: mode, Storage: config.Storage{StateDir: filepath.Join(t.TempDir(), "state"), MaxMegabytes: 500},
			Inventory: config.Inventory{Interfaces: []string{"eth0"}, RecentAfter: config.Duration{Duration: 15 * time.Minute}}}
		s, err := store.Open(t.Context(), cfg.Storage.StateDir, clock)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		if err := s.Update(t.Context(), func(tx *sql.Tx) error {
			return save(t.Context(), tx, cfg, collect.Batch{
				Observations: []inventory.Observation{arpFrom(now, "00:11:22:00:00:0a", "192.168.1.10")},
				Links:        []measure.Record{{Link: "box"}},
				Samples:      []measure.Sample{{Target: "sw", At: now}},
				Health:       health.Snapshot{Service: health.Service{StartedAt: now, Heartbeat: now}},
			}, health.Storage{})
		}); err != nil {
			t.Fatal(err)
		}
		status, err := readStatus(t.Context(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		if status.Sync.Queue != want {
			t.Errorf("%s: queue = %+v, want %+v", mode, status.Sync.Queue, want)
		}
		if mode == config.ModeLocal {
			continue
		}
		if err := s.Update(t.Context(), func(tx *sql.Tx) error {
			_, err := tx.Exec("UPDATE outbox SET rejected = 'invalid' WHERE type = 'health'")
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if status, err = readStatus(t.Context(), cfg); err != nil || !strings.Contains(strings.Join(status.Problems, " "), "1 événements refusés") {
			t.Errorf("problems = %v, %v", status.Problems, err)
		}
	}
}
