package main

import (
	"database/sql"
	"fmt"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/creynal/msp-probe/internal/collect"
	"github.com/creynal/msp-probe/internal/config"
	"github.com/creynal/msp-probe/internal/health"
	"github.com/creynal/msp-probe/internal/inventory"
	"github.com/creynal/msp-probe/internal/store"
)

// A contact and its answer go through the ordinary saving, survive a restart
// and are counted without naming a device.
func TestIdentificationIsSaved(t *testing.T) {
	now := time.Date(2026, 1, 2, 6, 0, 0, 0, time.UTC)
	setClock(t, now)
	cfg, err := config.Parse(fmt.Appendf(nil, `mode = "local"
[storage]
state_dir = %q
[inventory]
interfaces = ["eth0"]
segments = ["192.168.1.0/24"]
[identification]
enabled = true
`, filepath.Join(t.TempDir(), "state")))
	if err != nil {
		t.Fatal(err)
	}
	const mac = "00:11:22:00:00:0a"
	s, err := store.Open(t.Context(), cfg.Storage.StateDir, clock)
	if err != nil {
		t.Fatal(err)
	}
	contact := func(protocol, outcome string, list ...inventory.Attribute) inventory.Observation {
		return inventory.Observation{Source: protocol, Kind: inventory.Documentary, ObservedAt: now, Segment: "eth0", MAC: mac,
			Attributes: list, Attempt: inventory.Attempt{Protocol: protocol, Outcome: outcome}}
	}
	batch := collect.Batch{
		Observations: []inventory.Observation{
			{Source: "arp", Kind: inventory.Presence, ObservedAt: now, Segment: "eth0", MAC: mac, IPs: []netip.Addr{netip.MustParseAddr("192.168.1.10")}},
			contact("ssh", "closed"),
			contact("http", "answered", inventory.Attribute{Name: inventory.AttrHTTPTitle, Value: "Reolink", Confidence: inventory.Medium, Rule: "http-title"}),
		},
		Health: health.Snapshot{Service: health.Service{StartedAt: now, Heartbeat: now}},
	}
	if err := s.Update(t.Context(), func(tx *sql.Tx) error { return save(t.Context(), tx, cfg, batch, health.Storage{}) }); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if s, err = store.Open(t.Context(), cfg.Storage.StateDir, clock); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.Update(t.Context(), func(tx *sql.Tx) error {
		list, err := candidates(t.Context(), tx, cfg, now)
		if err == nil && (len(list) != 1 || list[0].Type != inventory.TypeCamera || len(list[0].Attempts) != 2 || !list[0].Attempts["ssh"].Equal(now)) {
			t.Errorf("candidates = %+v", list)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	st, err := readStatus(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	text := st.text()
	if !strings.Contains(text, "Services contacted, last results: 1 answered, 1 closed\n") || !strings.Contains(text, "  identification: pending\n") || strings.Contains(text, "192.168.1.10") {
		t.Errorf("status:\n%s", text)
	}
	if text := messages(limits(cfg)); !strings.Contains(text, "(ssh, ipp, http) of the devices: an EDR may report it") {
		t.Errorf("limits:\n%s", text)
	}
}
