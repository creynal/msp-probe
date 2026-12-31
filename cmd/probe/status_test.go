package main

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/creynal/msp-probe/internal/config"
	"github.com/creynal/msp-probe/internal/health"
	"github.com/creynal/msp-probe/internal/inventory"
	"github.com/creynal/msp-probe/internal/measure"
	"github.com/creynal/msp-probe/internal/store"
	"github.com/creynal/msp-probe/internal/tailnet"
)

func TestStatusLinks(t *testing.T) {
	now := time.Date(2026, 1, 2, 8, 10, 0, 0, time.UTC)
	setClock(t, now)
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.toml")
	document := fmt.Sprintf("mode = \"local\"\n[storage]\nstate_dir = %q\n[inventory]\ninterfaces = [\"eth0\"]\nsegments = [\"192.168.1.0/24\"]\n", filepath.Join(dir, "state"))
	for i, name := range []string{"box", "filtered", "vpn", "renamed", "young"} {
		document += fmt.Sprintf("[[links]]\nname = %q\npath = \"lan\"\nprotocol = \"icmp\"\ntarget = \"192.168.1.%d\"\n", name, i+1)
	}
	for i, name := range []string{"sw", "off", "moved", "new", "printer", "ups"} {
		document += fmt.Sprintf("[[snmp]]\nname = %q\naddress = \"192.168.1.%d\"\nversion = \"2c\"\ncommunity_file = \"/c\"\n", name, i+20)
	}
	for _, name := range []string{"debit", "cut", "changed"} {
		document += fmt.Sprintf("[[throughput]]\nname = %q\npath = \"internet\"\ntarget = \"https://files.test/%s\"\n", name, name)
	}
	if err := os.WriteFile(configPath, []byte(document), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := store.Open(t.Context(), filepath.Join(dir, "state"), clock)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	record := func(name, target string, received, expired int, rtt *measure.RTT, causes map[string]int) measure.Record {
		return measure.Record{Link: name, Path: "lan", Protocol: measure.ICMP, Target: target, Aggregate: measure.Aggregate{
			Start: now.Add(-6 * time.Minute), End: now.Add(-time.Minute), Complete: true, Planned: 10, Received: received, Expired: expired, RTT: rtt, Causes: causes}}
	}
	links := func(vpn health.State, cause, message string) []health.Collector {
		list := []health.Collector{{Name: "capture:eth0", State: health.Healthy, Since: now}, {Name: "link:vpn", State: vpn, Cause: cause, Message: message, Since: now}}
		for _, name := range []string{"box", "filtered", "renamed"} {
			list = append(list, health.Collector{Name: "link:" + name, State: health.Healthy, Since: now})
		}
		return list
	}
	save := func(collectors []health.Collector, records ...measure.Record) {
		t.Helper()
		if err := s.Update(t.Context(), func(tx *sql.Tx) error {
			if err := measure.Save(t.Context(), tx, records); err != nil {
				return err
			}
			if err := measure.SaveDownloads(t.Context(), tx, []measure.Download{
				{Target: "debit", Path: "internet", URL: "https://files.test/debit", At: now.Add(-2 * time.Hour), Bytes: 1, Rate: new(1.0)},
				{Target: "debit", Path: "internet", URL: "https://files.test/debit", At: now.Add(-time.Hour), Bytes: 50e6, DurationMS: 4310, Rate: new(92.807), Cached: true},
				{Target: "cut", Path: "internet", URL: "https://files.test/cut", At: now, Bytes: 1000, DurationMS: 10, Cause: "too_short"},
				{Target: "changed", Path: "internet", URL: "https://files.test/old", At: now, Rate: new(5.0)},
			}); err != nil {
				return err
			}
			errors := uint64(3)
			if err := measure.SaveSamples(t.Context(), tx, []measure.Sample{
				{Target: "sw", Address: "192.168.1.20", At: now.Add(-time.Minute), Answered: true, Uptime: 7200, Interfaces: []measure.Port{
					{Index: 1, Status: "up", InErrors: &errors}, {Index: 2, Status: "up"}, {Index: 3, Status: "down"}}},
				{Target: "printer", Address: "192.168.1.24", At: now, Answered: true, Printer: &measure.Printer{Errors: []string{"no_paper", "door_open"}}},
				{Target: "ups", Address: "192.168.1.25", At: now, Answered: true, UPS: &measure.UPS{Output: "battery", Battery: "normal", Charge: new(80), Remaining: new(int64(17))}},
				{Target: "off", Address: "192.168.1.21", At: now, Cause: "timeout"},
				{Target: "moved", Address: "192.168.1.99", At: now, Answered: true},
			}); err != nil {
				return err
			}
			return health.Record(t.Context(), tx, health.Snapshot{Service: health.Service{StartedAt: now, Heartbeat: now}, Collectors: collectors})
		}); err != nil {
			t.Fatal(err)
		}
	}
	show := func(wantCode int, fragments ...string) {
		t.Helper()
		var stdout, stderr bytes.Buffer
		if code := run([]string{"status", "--config", configPath}, &stdout, &stderr); code != wantCode {
			t.Errorf("code %d, want %d", code, wantCode)
		}
		for _, f := range fragments {
			if !strings.Contains(stdout.String(), f) {
				t.Errorf("missing %q in\n%s%s", f, &stdout, &stderr)
			}
		}
	}
	save(links(health.Healthy, "", ""),
		record("box", "192.168.1.1", 9, 1, &measure.RTT{Median: 1500 * time.Microsecond}, map[string]int{"timeout": 1}),
		record("filtered", "192.168.1.2", 0, 10, nil, map[string]int{"timeout": 10}),
		record("vpn", "192.168.1.3", 10, 0, &measure.RTT{}, nil),
		record("renamed", "192.168.1.77", 10, 0, &measure.RTT{}, nil)) // measured before the target changed
	// A silent target is a result, not a failure of the probe.
	show(exitOK, "box (lan, icmp): partial answers, 9 answers out of 10, median 1.5 ms, timeout × 1, 1 min ago",
		"filtered (lan, icmp): no answer, 0 answers out of 10", "vpn (lan, icmp): good",
		"renamed: no result yet", "young: no result yet", "link young: pending",
		"sw: 2 interfaces up, 1 with errors, uptime 2 h 00 min, 1 min ago", "off: cannot be read (timeout)",
		"moved: no result yet", "new: no result yet", "SNMP new: pending",
		"debit (internet): 92.8 Mbit/s, 50.0 MB in 4.3 s, served from a cache, 1 h 00 min ago",
		"cut (internet): unknown, 0.0 MB in 0.0 s, too_short, 0 s ago", "changed: no result yet", "throughput cut: pending",
		"printer: no_paper, door_open", "UPS: source battery, battery normal, charge 80%, runtime 17 min")
	save(links(health.Unreachable, measure.CauseInterface, "interface missing or down"))
	show(exitDegraded, "link vpn: unreachable (interface missing or down)")
}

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

	show(0, exitFailure, "status unavailable")
	s, err := store.Open(t.Context(), state, clock)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	show(0, exitDegraded, "has not recorded anything yet")

	save := func(now int, stopped bool, captureState health.State, message string, lastFrame int, devices ...string) {
		t.Helper()
		heard := at(lastFrame)
		code := ""
		if message != "" {
			code = health.CauseInterface
		}
		snapshot := health.Snapshot{
			Service: health.Service{Version: "test", StartedAt: at(0), Heartbeat: at(now)},
			Collectors: []health.Collector{
				{Name: "capture:eth0", State: captureState, Cause: code, Message: message, Since: at(0), LastSuccess: &heard},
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
	show(10, exitOK, "Status: healthy", "2 recent, 0 stale", "New in the last 24 h: 2",
		"192.168.1.0/24: covered", "192.168.2.0/24: invisible", "discovery: healthy", "reverse DNS: disabled", "disabled (local mode)")
	show(12, exitOK, "healthy")

	// Crash: no sudden disappearance, whatever the time spent.
	show(14, exitDegraded, "no heartbeat from the service for 4 min", "2 recent")
	show(600, exitDegraded, "0 recent, 0 stale, 0 known from another source, 2 undetermined")
	show(9, exitDegraded, "inconsistent clock")

	// Unplugged cable: the service lives, the interface is open and silent.
	save(40, false, health.Healthy, "", 10)
	show(40, exitDegraded, "capture eth0: no frame received for 30 min", "2 undetermined")
	save(41, false, health.Unreachable, "network is down", 10)
	show(41, exitDegraded, "capture eth0: unreachable (network is down)")
	clock = func() time.Time { return at(41) }
	var degraded bytes.Buffer
	run([]string{"status", "--json", "--config", configPath}, &degraded, io.Discard)
	var coded struct {
		SchemaVersion int `json:"schema_version"`
		Problems      []finding
		Collectors    []health.Collector
	}
	if err := json.Unmarshal(degraded.Bytes(), &coded); err != nil {
		t.Fatal(err)
	}
	want := finding{Code: problemCollector, Subject: "capture:eth0", Cause: "interface", Message: "capture eth0: unreachable (network is down)"}
	if coded.SchemaVersion != 2 || len(coded.Problems) != 1 || coded.Problems[0] != want || coded.Collectors[0].Cause != "interface" || coded.Collectors[0].Message != "network is down" {
		t.Errorf("JSON = %s", &degraded)
	}
	// A disabled or pending collector has no date, rather than a false one.
	if text := degraded.String(); strings.Contains(text, "0001-01-01") || !strings.Contains(text, `"since": "`+at(0).Format(time.RFC3339)+`"`) {
		t.Errorf("dates of the collectors: %s", text)
	}

	// Back for long enough: only the silent device is reported as gone.
	save(60, false, health.Healthy, "", 60, a)
	show(60, exitOK, "1 recent, 1 stale", "New in the last 24 h: 2")
	save(61, true, health.Healthy, "", 60)
	show(65, exitDegraded, "service stopped for 4 min")

	save(66, true, health.Denied, "missing capability", 60)
	show(66, exitDegraded, "service stopped", "capture eth0: access denied (missing capability)")
	save(61, true, health.Healthy, "", 60)

	clock = func() time.Time { return at(65) }
	var stdout, stderr bytes.Buffer
	if code := run([]string{"status", "--json", "--config", configPath}, &stdout, &stderr); code != exitDegraded {
		t.Errorf("JSON: code %d", code)
	}
	var got struct {
		Healthy, Running bool
		Problems         []finding
		Collectors       []struct{ Name, State string }
		Devices          map[string]int
		Sync             struct{ Enabled bool }
	}
	if err := json.Unmarshal(stdout.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Healthy || got.Running || len(got.Problems) != 1 || got.Problems[0].Code != problemStopped || len(got.Collectors) != 6 || got.Devices["stale"] != 1 || got.Sync.Enabled {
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

// While a person must approve the probe, nothing else matters, except a
// problem.
func TestWaitingForApproval(t *testing.T) {
	s := &status{Healthy: true, Sync: syncStatus{Enabled: true, waiting: true, customer: "acme", site: "headquarters"}}
	if got, want := s.text(), "Waiting for approval in the API: customer acme, site headquarters\n"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	s.problem(problemDiskFull, "", "", "disk almost full")
	s.Healthy = false
	for _, want := range []string{"Status: degraded", "disk almost full", "Devices:", "Sync: waiting for approval in the API"} {
		if !strings.Contains(s.text(), want) {
			t.Errorf("missing %q in\n%s", want, s.text())
		}
	}
}

// The reminder is for a device that a person may still have to approve.
func TestTailnetReminder(t *testing.T) {
	now := time.Now()
	for _, tt := range []struct {
		name          string
		mode          string
		key, enrolled bool
		sync          health.Collector
		want          bool
	}{
		{"just installed", config.ModeSync, true, false, health.Collector{}, true},
		{"waiting in the console", config.ModeSync, true, false, health.Collector{State: health.Denied, Cause: health.CauseApproval}, true},
		{"approval withdrawn", config.ModeSync, false, true, health.Collector{State: health.Denied, Cause: health.CauseApproval}, true},
		{"key refused", config.ModeSync, true, false, health.Collector{State: health.Denied, Cause: health.CauseCredentials}, false},
		{"no key", config.ModeSync, false, false, health.Collector{}, false},
		{"enrolled", config.ModeSync, false, true, health.Collector{}, false},
		{"waiting in the API", config.ModeSync, false, true, health.Collector{State: health.Pending, Cause: health.CauseApproval}, false},
		{"local", config.ModeLocal, true, false, health.Collector{}, false},
	} {
		dir := t.TempDir()
		if err := os.Mkdir(filepath.Join(dir, "tsnet"), 0o700); err != nil {
			t.Fatal(err)
		}
		for name, present := range map[string]bool{tailnet.KeyFile: tt.key, "tsnet/enrolled": tt.enrolled} {
			if present {
				if err := os.WriteFile(filepath.Join(dir, name), nil, 0o600); err != nil {
					t.Fatal(err)
				}
			}
		}
		known := map[string]health.Collector{}
		if tt.sync.State != "" {
			tt.sync.Name, tt.sync.Since = health.Sync, now
			known[health.Sync] = tt.sync
		}
		s := &status{GeneratedAt: now, Running: true, Service: &health.Service{StartedAt: now.Add(-time.Minute), Heartbeat: now}}
		s.judgeCollectors(config.Config{Mode: tt.mode, Storage: config.Storage{StateDir: dir}}, known)
		s.Healthy = len(s.Problems) == 0
		if got := strings.HasSuffix(s.text(), "\n"+tailnetReminder); got != tt.want {
			t.Errorf("%s: reminder %v, want %v in\n%s", tt.name, got, tt.want, s.text())
		}
	}
}
