package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/creynal/msp-probe/internal/capture"
	"github.com/creynal/msp-probe/internal/config"
	"github.com/creynal/msp-probe/internal/inventory"
)

// TestObserveWithLeases runs the reference site with an export: what was
// observed stays as it was, and the leases only add to it.
func TestObserveWithLeases(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		setClock(t, time.Now())
		clock = time.Now
		serve := func(text string) (status, map[string]inventory.Device, string) {
			t.Helper()
			dir := t.TempDir()
			path, file := filepath.Join(dir, "config.toml"), filepath.Join(dir, "leases.csv")
			if err := os.WriteFile(file, []byte(text), 0o640); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, fmt.Appendf(nil, `mode = "local"
[storage]
state_dir = %q
[inventory]
interfaces = ["eth0"]
segments = ["192.168.1.0/24"]
exclusions = ["192.168.1.250"]
[dhcp_windows]
file = %q
scopes = ["192.168.1.0/24", "192.168.20.0/24"]
`, filepath.Join(dir, "state"), file), 0o600); err != nil {
				t.Fatal(err)
			}
			cfg, err := config.Load(path)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan error)
			h := &quietHandle{replayHandle{frames: readFrames(t, filepath.Join(boxDir, "frames.txt")), closed: make(chan struct{})}}
			go func() {
				done <- observe(ctx, cfg, slog.New(slog.DiscardHandler), func(string) (capture.Handle, error) { return h, nil }, nil)
			}()
			time.Sleep(2 * time.Minute)
			synctest.Wait()
			s, err := readStatus(t.Context(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			document, err := inventoryDocument(t.Context(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			var stdout, stderr bytes.Buffer
			run([]string{"diagnostics", "--config", path}, &stdout, &stderr)
			cancel()
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			var decoded struct{ Devices []json.RawMessage }
			if err := json.Unmarshal([]byte(document), &decoded); err != nil {
				t.Fatal(err)
			}
			devices := make(map[string]inventory.Device)
			for _, raw := range decoded.Devices {
				var d struct {
					Type       string
					State      inventory.State
					Interfaces []inventory.Interface
					Addresses  []inventory.Address
					Attributes map[string]struct{ Value string }
				}
				if err := json.Unmarshal(raw, &d); err != nil {
					t.Fatal(err)
				}
				attributes := make(map[string]inventory.Value)
				for name, v := range d.Attributes {
					attributes[name] = inventory.Value{Evidence: inventory.Evidence{Value: v.Value}}
				}
				devices[d.Interfaces[0].MAC] = inventory.Device{Type: d.Type, State: d.State, Addresses: d.Addresses, Attributes: attributes}
			}
			return *s, devices, stdout.String()
		}
		const header = "IPAddress,ClientId,HostName,AddressState,LeaseExpiryTime,ExportedAt\n"
		line := func(ip, mac string) string {
			now := time.Now().UTC()
			return fmt.Sprintf("%s,%s,exported-name,Active,%s,%s\n", ip, strings.ReplaceAll(mac, ":", "-"), now.Add(time.Hour).Format(time.RFC3339), now.Format(time.RFC3339))
		}

		s, before, text := serve("")
		if s.Healthy || !strings.Contains(s.text(), "baux DHCP Windows : partiellement disponible (fichier refusé") || len(before) != 9 {
			t.Errorf("refused file, %d devices:\n%s", len(before), s.text())
		}
		if !strings.Contains(text, "baux DHCP Windows, ") || !strings.Contains(text, "Un bail DHCP Windows ne prouve aucune présence") {
			t.Errorf("diagnostics:\n%s", text)
		}

		export := header + line("192.168.20.9", "00:11:22:00:0f:01") + line("192.168.1.250", "00:11:22:00:0f:02") + line("192.168.30.9", "00:11:22:00:0f:03")
		for mac := range before {
			export += line("192.168.20.10", mac)
		}
		s, after, _ := serve(export)
		if !s.Healthy || !strings.Contains(s.text(), "baux DHCP Windows : sain") || len(after) != 10 {
			t.Errorf("%d devices:\n%s", len(after), s.text())
		}
		if d := after["00:11:22:00:0f:01"]; d.State != inventory.StateExternal || d.Attributes[inventory.AttrName].Value != "exported-name" || len(d.Addresses) != 0 {
			t.Errorf("leased device = %+v", d)
		}
		for mac, old := range before {
			d := after[mac]
			if d.State != old.State || d.Type != old.Type || len(d.Addresses) != len(old.Addresses) {
				t.Errorf("%s: %+v, was %+v", mac, d, old)
			}
			if name := old.Attributes[inventory.AttrName].Value; name != "" && d.Attributes[inventory.AttrName].Value != name {
				t.Errorf("%s: renamed %q", mac, d.Attributes[inventory.AttrName].Value)
			}
			if d.Attributes[inventory.AttrDHCPLease].Value == "" {
				t.Errorf("%s: no lease", mac)
			}
		}
	})
}
