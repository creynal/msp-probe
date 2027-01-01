package main

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/creynal/msp-probe/internal/service"
)

func TestUninstallCommand(t *testing.T) {
	savedInstaller, savedInteractive := systemInstaller, interactive
	t.Cleanup(func() { systemInstaller, interactive, input = savedInstaller, savedInteractive, os.Stdin })
	root := t.TempDir()
	systemInstaller = func() (service.Installer, error) {
		return service.Installer{Root: root,
			Run:    func(string, ...string) error { return nil },
			Lookup: func(string) (int, int, error) { return 990, 991, nil },
		}, nil
	}
	state := filepath.Join(root, service.StateDir)
	try := func(terminal bool, typed string, want int, fragment string, left bool, args ...string) {
		t.Helper()
		if err := os.MkdirAll(state, 0o700); err != nil {
			t.Fatal(err)
		}
		input, interactive = strings.NewReader(typed), func() bool { return terminal }
		var stdout, stderr bytes.Buffer
		code := run(append([]string{"uninstall"}, args...), &stdout, &stderr)
		if all := stdout.String() + stderr.String(); code != want || !strings.Contains(all, fragment) {
			t.Errorf("%q %q: code %d, want %d and %q in\n%s", typed, args, code, want, fragment, all)
		}
		if _, err := os.Stat(state); errors.Is(err, fs.ErrNotExist) == left {
			t.Errorf("%q %q: state left: %v, want %v", typed, args, !left, left)
		}
	}
	// Only an explicit answer deletes.
	for _, typed := range []string{"", "\n", "n\n", "yes please\n", "Y"} {
		try(true, typed, exitFailure, "Nothing was changed", true)
	}
	try(false, "Y\n", exitUsage, "--yes", true) // nobody to confirm
	try(true, "Y\n", exitOK, "Removed: "+service.StateDir, false)
	try(true, "y\n", exitOK, "Tailscale console", false)
	try(false, "", exitOK, "Removed: "+service.StateDir, false, "--yes")
	try(true, "", exitOK, "Usage", true, "--help")

	os.RemoveAll(state)
	var stdout bytes.Buffer
	if code := run([]string{"uninstall", "--yes"}, &stdout, &stdout); code != exitOK || !strings.Contains(stdout.String(), "not installed") {
		t.Errorf("nothing installed: %d, %s", code, &stdout)
	}
	systemInstaller = func() (service.Installer, error) { return service.Installer{}, errors.New("must run as root") }
	try(true, "Y\n", exitFailure, "must run as root", true)
}
