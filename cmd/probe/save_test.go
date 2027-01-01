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
	for mode, want := range map[string]outbox.Counts{config.ModeLocal: {}, config.ModeSync: {Pending: 6}} { // novelty, link, reading, test, health, snapshot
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
				Links:        []measure.Record{{Link: "box", Aggregate: measure.Aggregate{Planned: 1}}},
				Samples:      []measure.Sample{{Target: "sw", At: now}},
				Downloads:    []measure.Download{{Target: "a", At: now}},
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
		if status, err = readStatus(t.Context(), cfg); err != nil || !strings.Contains(messages(status.Problems), "1 events rejected") {
			t.Errorf("problems = %v, %v", status.Problems, err)
		}
	}
}

// Without space left, measures are counted as lost: neither kept nor queued.
func TestSaveWithoutSpace(t *testing.T) {
	now := time.Date(2026, 1, 2, 8, 0, 0, 0, time.UTC)
	setClock(t, now)
	p := newSite(t, 500e6)
	if err := p.s.Update(t.Context(), func(tx *sql.Tx) error {
		if err := save(t.Context(), tx, p.cfg, collect.Batch{
			Links:     []measure.Record{{Link: "box"}},
			Samples:   []measure.Sample{{Target: "sw", At: now}},
			Downloads: []measure.Download{{Target: "a", At: now}, {Target: "b", At: now}},
			Health:    health.Snapshot{Service: health.Service{StartedAt: now, Heartbeat: now}},
		}, health.Storage{Level: health.LevelCritical}); err != nil {
			return err
		}
		for _, table := range []string{"link_metrics", "snmp_metrics", "throughput_metrics"} {
			var n int
			if err := tx.QueryRow("SELECT count(*) FROM " + table).Scan(&n); err != nil || n != 0 {
				t.Errorf("%s: %d rows, %v", table, n, err)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{outbox.TypeLinkWindow, outbox.TypeSample, outbox.TypeThroughput} {
		if n := p.pending(kind); n != 0 {
			t.Errorf("%d %s queued", n, kind)
		}
	}
	if l := p.losses(); l[health.LossLinkWindow] != 1 || l[health.LossSample] != 1 || l[health.LossThroughput] != 2 {
		t.Errorf("losses = %v", l)
	}
}
