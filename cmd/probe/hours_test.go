package main

import (
	"database/sql"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/creynal/msp-probe/internal/config"
	"github.com/creynal/msp-probe/internal/health"
	"github.com/creynal/msp-probe/internal/store"
)

// A link that is not measured at night is not a problem, and it shows.
func TestOutsideHours(t *testing.T) {
	now := time.Date(2026, 1, 2, 6, 0, 0, 0, time.UTC) // 07:00 in Paris
	setClock(t, now)
	cfg, err := config.Parse(fmt.Appendf(nil, `mode = "local"
timezone = "Europe/Paris"
[storage]
state_dir = %q
[inventory]
interfaces = ["eth0"]
segments = ["192.168.1.0/24"]
[[links]]
name = "box"
path = "lan"
protocol = "icmp"
target = "192.168.1.1"
hours = "07:30-19:00"
days = ["mon", "fri"]
[[links]]
name = "always"
path = "lan"
protocol = "icmp"
target = "192.168.1.1"
[[throughput]]
name = "internet"
path = "internet"
target = "https://files.test/a"
hours = "12:00-14:00"
`, filepath.Join(t.TempDir(), "state")))
	if err != nil {
		t.Fatal(err)
	}
	s, err := store.Open(t.Context(), cfg.Storage.StateDir, clock)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.Update(t.Context(), func(tx *sql.Tx) error {
		return health.Record(t.Context(), tx, health.Snapshot{Service: health.Service{StartedAt: now, Heartbeat: now}, Collectors: []health.Collector{
			{Name: "capture:eth0", State: health.Healthy, Since: now},
			{Name: "link:box", State: health.Disabled, Cause: health.CauseSchedule, Message: "outside its hours", Since: now}}})
	}); err != nil {
		t.Fatal(err)
	}
	st, err := readStatus(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if text := st.text(); !st.Links[0].Paused || st.Links[1].Paused || !strings.Contains(text, "  box: no result yet, outside its hours\n") || !strings.Contains(text, "  always: no result yet\n") {
		t.Errorf("status:\n%s", text)
	}
	for _, p := range st.Problems {
		if p.Subject == "link:box" {
			t.Errorf("problem: %+v", p)
		}
	}
	setClock(t, now.Add(30*time.Minute))
	if st, err = readStatus(t.Context(), cfg); err != nil || st.Links[0].Paused {
		t.Errorf("still paused at 07:30, %v", err)
	}
	text := messages(limits(cfg))
	for _, want := range []string{"Link box: measured only 07:30-19:00, mon fri (Europe/Paris)", "Throughput internet: tested only 12:00-14:00 (Europe/Paris)"} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in\n%s", want, text)
		}
	}
	if l := links(cfg); l[0].Active == nil || l[1].Active != nil || downloads(cfg)[0].Active == nil {
		t.Error("the hours do not reach the measurements")
	}
}
