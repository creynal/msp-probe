package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/creynal/msp-probe/internal/store"
)

func TestDiagnostics(t *testing.T) {
	now := time.Date(2026, 1, 2, 8, 0, 0, 0, time.UTC)
	setClock(t, now)
	dir := t.TempDir()
	state, token, path := filepath.Join(dir, "state"), filepath.Join(dir, "token"), filepath.Join(dir, "config.toml")
	if err := os.WriteFile(path, fmt.Appendf(nil, `
mode = "sync"
[storage]
state_dir = %q
[inventory]
interfaces = ["absent0"]
segments = ["192.168.1.0/24", "192.168.2.0/24"]
[verification]
discovery_segments = ["192.168.1.0/24"]
[sync]
host = "ingest.example.test"
token_file = %q
`, state, token), 0o600); err != nil {
		t.Fatal(err)
	}
	show := func(fragments ...string) diagnostics {
		t.Helper()
		var stdout, stderr bytes.Buffer
		if code := run([]string{"diagnostics", "--config", path}, &stdout, &stderr); code != exitDegraded {
			t.Errorf("code %d: %s", code, &stderr)
		}
		for _, f := range fragments {
			if !strings.Contains(stdout.String(), f) {
				t.Errorf("missing %q in\n%s", f, &stdout)
			}
		}
		stdout.Reset()
		if code := run([]string{"diagnostics", "--json", "--config", path}, &stdout, &stderr); code != exitDegraded || strings.Contains(stdout.String(), "synthetic-secret") {
			t.Errorf("JSON: code %d\n%s", code, &stdout)
		}
		var d diagnostics
		if err := json.Unmarshal(stdout.Bytes(), &d); err != nil {
			t.Fatal(err)
		}
		return d
	}

	// Useful even before the first start, and changes nothing.
	d := show("base illisible", "absent0 : introuvable", "répertoire d'état : absent", "jeton de la sonde : absent",
		"192.168.2.0/24 : pas entièrement vérifié", "DNS inverse non configuré")
	if d.Status != nil {
		t.Error("a status without a database")
	}
	if _, err := os.Stat(state); err == nil {
		t.Error("the state directory was created")
	}

	s, err := store.Open(t.Context(), state, clock)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := os.WriteFile(token, []byte("synthetic-secret-value"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(state, "enroll.key"), []byte("tskey-auth-synthetic-secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	d = show("jeton de la sonde : type, taille ou droits incorrects", "clé d'enrôlement en attente", "n'a encore rien enregistré")
	if d.Status == nil || d.DatabaseBytes == 0 || len(d.Files) != 3 || d.Files[0].State != "ok" {
		t.Errorf("diagnostics = %+v", d)
	}
}
