package main

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/creynal/msp-probe/internal/health"
	"github.com/creynal/msp-probe/internal/inventory"
	"github.com/creynal/msp-probe/internal/store"
)

func TestStatus(t *testing.T) {
	start := time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC)
	at := func(minute int) time.Time { return start.Add(time.Duration(minute) * time.Minute) }
	setClock(t, start)
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	configPath := filepath.Join(dir, "config.toml")
	if err := os.WriteFile(configPath, fmt.Appendf(nil, `
mode = "local"
[storage]
state_dir = %q
[inventory]
interfaces = ["eth0"]
segments = ["192.168.1.0/24", "192.168.2.0/24"]
[verification]
discovery_segments = ["192.168.1.0/24"]
`, state), 0o600); err != nil {
		t.Fatal(err)
	}
	show := func(minute, wantCode int, fragments ...string) {
		t.Helper()
		clock = func() time.Time { return at(minute) }
		var stdout, stderr bytes.Buffer
		if code := run([]string{"status", "--config", configPath}, &stdout, &stderr); code != wantCode {
			t.Errorf("minute %d: code %d, want %d\n%s%s", minute, code, wantCode, &stdout, &stderr)
		}
		for _, f := range fragments {
			if !strings.Contains(stdout.String()+stderr.String(), f) {
				t.Errorf("minute %d: missing %q in\n%s%s", minute, f, &stdout, &stderr)
			}
		}
	}

	show(0, exitFailure, "état indisponible")
	s, err := store.Open(t.Context(), state, clock)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	show(0, exitDegraded, "n'a encore rien enregistré")

	save := func(now int, stopped bool, captureState health.State, cause string, lastFrame int, devices ...string) {
		t.Helper()
		heard := at(lastFrame)
		snapshot := health.Snapshot{
			Service: health.Service{Version: "test", StartedAt: at(0), Heartbeat: at(now)},
			Collectors: []health.Collector{
				{Name: "capture:eth0", State: captureState, Cause: cause, Since: at(0), LastSuccess: &heard},
				{Name: "capture:gone0", State: health.Unreachable, Since: at(0)}, // no longer configured
				{Name: "discovery", State: health.Healthy, Since: at(1), LastSuccess: &heard},
			},
			Listened: []health.Listened{{Segment: "eth0", Interval: inventory.Interval{Start: at(0), End: heard}}},
		}
		if stopped {
			end := at(now)
			snapshot.Service.StoppedAt = &end
		}
		if err := s.Update(t.Context(), func(tx *sql.Tx) error {
			for i, mac := range devices {
				o := arpFrom(at(lastFrame), mac, fmt.Sprintf("192.168.1.%d", 10+i))
				if _, err := inventory.Apply(t.Context(), tx, o); err != nil {
					return err
				}
			}
			return health.Record(t.Context(), tx, snapshot)
		}); err != nil {
			t.Fatal(err)
		}
	}
	a, b := "00:11:22:00:00:0a", "00:11:22:00:00:0b"

	save(10, false, health.Healthy, "", 10, a, b)
	show(10, exitOK, "État : sain", "2 récents, 0 anciens", "Nouveaux sur 24 h : 2",
		"192.168.1.0/24 : couvert", "192.168.2.0/24 : invisible", "découverte : sain", "DNS inverse : désactivé", "désactivée (mode local)")
	show(12, exitOK, "sain")

	// Crash: no sudden disappearance, whatever the time spent.
	show(14, exitDegraded, "sans signe de vie depuis 4 min", "2 récents")
	show(600, exitDegraded, "0 récents, 0 anciens, 0 connus par une autre source, 2 indéterminés")
	show(9, exitDegraded, "horloge incohérente")

	// Unplugged cable: the service lives, the interface is open and silent.
	save(40, false, health.Healthy, "", 10)
	show(40, exitDegraded, "écoute eth0 : aucune trame reçue depuis 30 min", "2 indéterminés")
	save(41, false, health.Unreachable, "network is down", 10)
	show(41, exitDegraded, "écoute eth0 : inaccessible (network is down)")

	// Back for long enough: only the silent device is reported as gone.
	save(60, false, health.Healthy, "", 60, a)
	show(60, exitOK, "1 récents, 1 anciens", "Nouveaux sur 24 h : 2")
	save(61, true, health.Healthy, "", 60)
	show(65, exitDegraded, "service arrêté depuis 4 min")

	save(66, true, health.Denied, "droit manquant", 60)
	show(66, exitDegraded, "service arrêté", "écoute eth0 : accès refusé (droit manquant)")
	save(61, true, health.Healthy, "", 60)

	clock = func() time.Time { return at(65) }
	var stdout, stderr bytes.Buffer
	if code := run([]string{"status", "--json", "--config", configPath}, &stdout, &stderr); code != exitDegraded {
		t.Errorf("JSON: code %d", code)
	}
	var got struct {
		Healthy, Running bool
		Problems         []string
		Collectors       []struct{ Name, State string }
		Devices          map[string]int
		Sync             struct{ Enabled bool }
	}
	if err := json.Unmarshal(stdout.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Healthy || got.Running || len(got.Problems) != 1 || len(got.Collectors) != 4 || got.Devices["stale"] != 1 || got.Sync.Enabled {
		t.Errorf("JSON = %s", &stdout)
	}
	if strings.Contains(stdout.String(), a) || strings.Contains(stdout.String(), "192.168.1.10") {
		t.Error("the status names a device")
	}
}

func arpFrom(at time.Time, mac, ip string) inventory.Observation {
	return inventory.Observation{Source: "arp", Kind: inventory.Presence, ObservedAt: at, Segment: "eth0", MAC: mac,
		IPs: []netip.Addr{netip.MustParseAddr(ip)}}
}
