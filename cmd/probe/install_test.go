package main

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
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
	savedDetect, savedSecret := detected, readSecret
	t.Cleanup(func() { detected, readSecret = savedDetect, savedSecret })
	detected = config.Detector{
		Interface: func() string { return "eth0" },
		Segments:  func([]string) []string { return []string{"192.168.1.0/24"} },
	}
	const key = "tskey-auth-synthetic"
	readSecret = func() (string, error) { return key, nil }
	t.Setenv(keyVariable, "")

	installed := filepath.Join(root, service.ConfigFile)
	keyFile := filepath.Join(root, service.StateDir, "enroll.key")
	example := "../../examples/sync.toml"
	try := func(terminal bool, typed string, want int, fragment string, args ...string) {
		t.Helper()
		input, interactive = strings.NewReader(typed), func() bool { return terminal }
		var stdout, stderr bytes.Buffer
		code := run(append([]string{"install"}, args...), &stdout, &stderr)
		all := stdout.String() + stderr.String()
		if code != want || !strings.Contains(all, fragment) {
			t.Errorf("%q: code %d, want %d and %q in\n%s", args, code, want, fragment, all)
		}
		if strings.Contains(all, "synthetic") {
			t.Errorf("%q: key shown in\n%s", args, all)
		}
	}
	untouched := func() {
		t.Helper()
		for _, path := range []string{installed, keyFile, filepath.Join(root, service.Binary)} {
			if _, err := os.Stat(path); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("%s: installed in spite of the refusal: %v", path, err)
			}
		}
	}
	reset := func() {
		for _, dir := range []string{service.ConfigDir, service.StateDir, service.Binary} {
			os.RemoveAll(filepath.Join(root, dir))
		}
	}
	check := func(want config.Sync, wantKey string) {
		t.Helper()
		cfg, err := config.Load(installed)
		if err != nil || cfg.Sync != want {
			t.Errorf("installed: %+v, %v", cfg.Sync, err)
		}
		if got, _ := os.ReadFile(keyFile); strings.TrimSpace(string(got)) != wantKey {
			t.Errorf("key = %q, want %q", got, wantKey)
		}
		if info, err := os.Stat(keyFile); err == nil && info.Mode().Perm() != 0o600 {
			t.Errorf("key mode = %v", info.Mode())
		}
	}
	options := []string{"--api", "ingest.example.test", "--customer", "acme", "--site", "headquarters"}
	with := func(more ...string) []string { return append(slices.Clone(options), more...) }

	// The RMM has no terminal: nothing is asked, nothing is installed.
	try(false, "ingest.example.test\nacme\nheadquarters\n", exitConfig, "sync.customer", "--config", example)
	try(true, "ingest.example.test\n", exitConfig, "sync.customer", "--config", example) // interrupted
	try(false, "", exitConfig, "sync.site", "--config", example, "--api", "ingest.example.test", "--customer", "acme", "--site", "Head Quarters")
	try(false, "", exitUsage, "-customer: empty value", "--customer", "")
	try(false, "", exitConfig, "not found", "--config", "missing.toml")
	try(true, "", exitConfig, "sync.customer", "--unattended", "--api", "ingest.example.test") // even with a terminal
	try(false, "", exitConfig, "enrollment key", with("--unattended")...)
	try(true, "\nno\n", exitConfig, "cancelled", with("--config", example)...)
	bad := filepath.Join(t.TempDir(), "bad")
	if err := os.WriteFile(bad, []byte("tskey-client-synthetic"), 0o600); err != nil {
		t.Fatal(err)
	}
	try(false, "", exitConfig, "tskey-auth-", with("--unattended", "--auth-key-file", bad)...)
	untouched()

	want := config.Sync{Host: "ingest.example.test", Customer: "acme", Site: "headquarters"}
	// As before, without the new option: the key may come later.
	try(false, "", exitOK, "customer acme, site headquarters, API ingest.example.test", with("--config", example)...)
	check(want, "")
	// Later on, the installed configuration is the file.
	t.Setenv(keyVariable, key)
	try(false, "", exitOK, "enrollment key", "--unattended")
	check(want, key)
	t.Setenv(keyVariable, "")
	try(false, "", exitOK, "site headquarters", "--unattended") // the key is already there
	// Enrolled: the used key of a job run again is ignored.
	if err := errors.Join(os.Remove(keyFile), os.Mkdir(filepath.Join(root, service.StateDir, "tsnet"), 0o700),
		os.WriteFile(filepath.Join(root, service.StateDir, "tsnet/enrolled"), nil, 0o600)); err != nil {
		t.Fatal(err)
	}
	t.Setenv(keyVariable, key)
	try(false, "", exitOK, "already enrolled", "--unattended")
	check(want, "")
	t.Setenv(keyVariable, "")
	// The command line replaces the file.
	try(false, "", exitOK, "customer other", "--unattended", "--customer", "other")
	check(config.Sync{Host: want.Host, Customer: "other", Site: want.Site}, "")

	reset()
	good := filepath.Join(t.TempDir(), "good")
	if err := os.WriteFile(good, []byte(key+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	try(false, "", exitOK, "Nothing was changed", with("--unattended", "--auth-key-file", good, "--dry-run")...)
	untouched()
	try(false, "", exitOK, "detected", with("--unattended", "--auth-key-file", good)...)
	check(want, key)
	reset()
	try(false, "", exitOK, "local", "--unattended", "--mode", "local")
	check(config.Sync{}, "")
	reset()
	try(true, "\ningest.example.test\nacme\nheadquarters\n\n\n\n\n", exitOK, keyHint)
	check(want, key)
	// A key that waits may have been refused: it can be replaced, or kept.
	const other = "tskey-auth-synthetic-2"
	readSecret = func() (string, error) { return other, nil }
	try(true, "\n", exitOK, "Enter keeps")
	check(want, other)
	readSecret = func() (string, error) { return "", nil }
	try(true, "\n", exitOK, "Enter keeps")
	check(want, other)

	// Without the rights, it fails before the questions.
	reset()
	systemInstaller = func() (service.Installer, error) { return service.Installer{}, errors.New("must run as root") }
	try(true, "x\n", exitFailure, "must run as root")
}

// The RMM often gives /dev/null as input: a device, but not a terminal.
func TestNullIsNotATerminal(t *testing.T) {
	null, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer null.Close()
	saved := os.Stdin
	defer func() { os.Stdin = saved }()
	os.Stdin = null
	if interactive() {
		t.Error("/dev/null taken for a terminal")
	}
}
