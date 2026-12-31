package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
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
customer = "acme"
site = "headquarters"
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
	d := show("cannot read the database", "absent0: not found", "state directory: missing", "probe token: missing",
		"192.168.2.0/24: not fully checked", "Reverse DNS not configured")
	has := func(want finding) {
		t.Helper()
		if !slices.ContainsFunc(append(slices.Clone(d.Problems), d.Limits...), func(f finding) bool {
			return f.Code == want.Code && f.Subject == want.Subject && f.Cause == want.Cause && f.Message != ""
		}) {
			t.Errorf("missing %+v in %+v, %+v", want, d.Problems, d.Limits)
		}
	}
	has(finding{Code: problemDatabase})
	has(finding{Code: problemInterface, Subject: "absent0", Cause: "missing"})
	has(finding{Code: problemFile, Subject: "sync.token_file", Cause: "missing"})
	has(finding{Code: limitUnchecked, Subject: "192.168.2.0/24"})
	has(finding{Code: limitARP})
	if d.SchemaVersion != 2 || d.Status != nil {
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
	d = show("probe token: accessible to other accounts", "pending enrollment key", "has not recorded anything yet")
	if d.Status == nil || d.DatabaseBytes == 0 || len(d.Files) != 3 || d.Files[0].Role != "state_dir" || d.Files[0].State != "ok" || d.Files[1].State != "exposed" {
		t.Errorf("diagnostics = %+v", d)
	}
}
