package main

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/creynal/msp-probe/internal/config"
	"github.com/creynal/msp-probe/internal/service"
)

// TestInstallPlace installs below a temporary directory, from a configuration
// that leaves out what differs between sites.
func TestInstallPlace(t *testing.T) {
	root := t.TempDir()
	for _, dir := range []string{"etc/systemd/system", "usr/local/bin", "var/lib"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	saved := []any{systemInstaller, input, interactive}
	t.Cleanup(func() {
		systemInstaller = saved[0].(func() (service.Installer, error))
		interactive = saved[2].(func() bool)
		input = os.Stdin
	})
	systemInstaller = func() (service.Installer, error) {
		return service.Installer{Root: root,
			Run:    func(string, ...string) error { return nil },
			Lookup: func(string) (int, int, error) { return 990, 991, nil },
			Chown:  func(string, int, int) error { return nil },
			Owner:  func(string, fs.FileInfo) (int, int) { return 0, 0 },
		}, nil
	}
	installed := filepath.Join(root, service.ConfigFile)
	example := "../../examples/sync.toml"
	try := func(terminal bool, typed string, want int, fragment string, args ...string) {
		t.Helper()
		input, interactive = strings.NewReader(typed), func() bool { return terminal }
		var stdout, stderr bytes.Buffer
		if code := run(append([]string{"install", "--config", example}, args...), &stdout, &stderr); code != want {
			t.Errorf("%v: code %d, want %d: %s", args, code, want, &stderr)
		}
		if all := stdout.String() + stderr.String(); !strings.Contains(all, fragment) {
			t.Errorf("%v: missing %q in\n%s", args, fragment, all)
		}
	}
	check := func(want config.Sync) {
		t.Helper()
		cfg, err := config.Load(installed)
		if err != nil || cfg.Sync != want {
			t.Errorf("installed: %+v, %v", cfg.Sync, err)
		}
		os.Remove(installed)
	}

	// The RMM has no terminal: nothing is asked, nothing is installed.
	try(false, "ingest.example.test\nacme\nheadquarters\n", exitConfig, "sync.customer")
	try(true, "ingest.example.test\n", exitConfig, "sync.customer") // interrupted
	try(false, "", exitConfig, "sync.site", "--api", "ingest.example.test", "--customer", "acme", "--site", "Head Quarters")
	if _, err := os.Stat(installed); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("installed in spite of the error: %v", err)
	}

	want := config.Sync{Host: "ingest.example.test", Customer: "acme", Site: "headquarters"}
	try(false, "", exitOK, "customer acme, site headquarters, API ingest.example.test", "--api", "ingest.example.test", "--customer", "acme", "--site", "headquarters")
	check(want)
	try(true, "ingest.example.test\nacme\nheadquarters\n", exitOK, "Customer slug")
	check(want)
	try(true, "acme\n", exitOK, "Customer slug", "--api", "ingest.example.test", "--site", "headquarters")
	check(want)

	// Without the rights, it fails before the questions.
	systemInstaller = func() (service.Installer, error) { return service.Installer{}, errors.New("must run as root") }
	try(true, "x\n", exitFailure, "must run as root")
}
