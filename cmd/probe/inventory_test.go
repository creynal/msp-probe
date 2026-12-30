package main

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/creynal/msp-probe/internal/inventory"
	"github.com/creynal/msp-probe/internal/store"
)

func TestInventoryJSON(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	configPath := filepath.Join(dir, "config.toml")
	config := fmt.Sprintf("mode = \"local\"\n[storage]\nstate_dir = %q\n[inventory]\ninterfaces = [\"eth0\"]\nsegments = [\"192.168.1.0/24\"]\n", state)
	if err := os.WriteFile(configPath, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	inventoryJSON := func(want int) string {
		t.Helper()
		var stdout, stderr bytes.Buffer
		if code := run([]string{"inventory", "--json", "--config", configPath}, &stdout, &stderr); code != want {
			t.Fatalf("exit code %d, want %d: %s", code, want, &stderr)
		}
		return stdout.String()
	}

	// Never started: an error, and nothing is created.
	if out := inventoryJSON(exitFailure); out != "" {
		t.Errorf("stdout = %q, want empty", out)
	}
	if _, err := os.Stat(state); !os.IsNotExist(err) {
		t.Errorf("state directory created by a consultation: %v", err)
	}

	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	setClock(t, now)
	s, err := store.Open(t.Context(), state, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if out := inventoryJSON(exitOK); !strings.Contains(out, `"devices": []`) {
		t.Errorf("empty inventory = %s", out)
	}
	if err := s.Update(t.Context(), func(tx *sql.Tx) error {
		_, err := inventory.Apply(t.Context(), tx, inventory.Observation{
			Source: "mdns", Kind: inventory.Presence, ObservedAt: now, Segment: "eth0", MAC: "00:11:22:00:00:0a",
			Attributes: []inventory.Attribute{{Name: inventory.AttrName, Value: "pc<1>", Confidence: inventory.Medium, Rule: "mdns-host"}},
		})
		return err
	}); err != nil {
		t.Fatal(err)
	}

	var table, stderr bytes.Buffer
	if code := run([]string{"inventory", "--table", "--config", configPath}, &table, &stderr); code != exitOK || !strings.Contains(table.String(), "pc<1>") {
		t.Errorf("table: exit code %d, %s%s", code, &table, &stderr)
	}

	running := inventoryJSON(exitOK) // the writer is still open
	var got struct {
		SchemaVersion int    `json:"schema_version"`
		ProbeUUID     string `json:"probe_uuid"`
		Devices       []struct {
			LastSeen   time.Time `json:"last_seen"`
			Attributes map[string]struct {
				Value, Source, Confidence, Rule string
			}
		}
	}
	if err := json.Unmarshal([]byte(running), &got); err != nil {
		t.Fatal(err)
	}
	if got.SchemaVersion != 1 || got.ProbeUUID != s.Probe().UUID.String() || len(got.Devices) != 1 {
		t.Fatalf("unexpected document: %s", running)
	}
	name := got.Devices[0].Attributes["name"]
	if name.Value != "pc<1>" || name.Source != "mdns" || name.Confidence != "medium" || name.Rule != "mdns-host" || !got.Devices[0].LastSeen.Equal(now) {
		t.Errorf("unexpected device: %+v", got.Devices[0])
	}

	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if stopped := inventoryJSON(exitOK); stopped != running {
		t.Errorf("output differs after the service stopped:\n%s\n%s", running, stopped)
	}
}
