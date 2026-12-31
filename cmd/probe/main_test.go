package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestRun(t *testing.T) {
	const example = "../../examples/box-only.toml"
	invalid := filepath.Join(t.TempDir(), "invalid.toml")
	if err := os.WriteFile(invalid, []byte("bogus = 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name       string
		args       []string
		wantCode   int
		wantStdout []string
		wantStderr []string
	}{
		{"version", []string{"version"}, exitOK, []string{"probe ", "revision: ", "os/arch: " + runtime.GOOS + "/" + runtime.GOARCH}, nil},
		{"help command", []string{"help"}, exitOK, []string{"Usage", "version"}, nil},
		{"help long flag", []string{"--help"}, exitOK, []string{"Usage", "version"}, nil},
		{"help short flag", []string{"-h"}, exitOK, []string{"Usage", "version"}, nil},
		{"version help", []string{"version", "--help"}, exitOK, []string{"Usage", "probe version"}, nil},
		{"no command", nil, exitUsage, nil, []string{"Usage"}},
		{"unknown global option", []string{"--bogus"}, exitUsage, nil, []string{"--bogus"}},
		{"unknown version option", []string{"version", "--bogus"}, exitUsage, nil, []string{"bogus"}},
		{"unexpected version argument", []string{"version", "extra"}, exitUsage, nil, []string{"extra"}},
		{"unexpected help argument", []string{"help", "extra"}, exitUsage, nil, []string{"extra"}},
		{"check-config valid", []string{"check-config", "--config", example}, exitOK, []string{"Valid"}, nil},
		{"check-config equals form", []string{"check-config", "--config=" + example}, exitOK, []string{"Valid"}, nil},
		{"check-config help", []string{"check-config", "--help"}, exitOK, []string{"Usage", "--config"}, nil},
		{"check-config invalid", []string{"check-config", "--config", invalid}, exitConfig, nil, []string{invalid, "bogus"}},
		{"check-config missing file", []string{"check-config", "--config", invalid + ".absent"}, exitConfig, nil, []string{"configuration not found", invalid + ".absent", "--config <file>"}},
		{"check-config directory", []string{"check-config", "--config", filepath.Dir(invalid)}, exitConfig, nil, []string{"invalid configuration", "regular file"}},
		{"check-config without file", []string{"check-config"}, exitUsage, nil, []string{"--config"}},
		{"check-config without value", []string{"check-config", "--config"}, exitUsage, nil, []string{"config"}},
		{"check-config unknown option", []string{"check-config", "--bogus"}, exitUsage, nil, []string{"bogus"}},
		{"check-config extra argument", []string{"check-config", "--config", example, "extra"}, exitUsage, nil, []string{"extra"}},
		{"run help", []string{"run", "--help"}, exitOK, []string{"Usage", "CAP_NET_RAW"}, nil},
		{"run unknown option", []string{"run", "--bogus"}, exitUsage, nil, []string{"bogus"}},
		{"run invalid config", []string{"run", "--config", invalid}, exitConfig, nil, []string{"bogus"}},
		{"install help", []string{"install", "--help"}, exitOK, []string{"Usage", "systemd"}, nil},
		{"install without anything", []string{"install", "--unattended"}, exitConfig, nil, []string{"sync.customer"}},
		{"install invalid config", []string{"install", "--config", invalid}, exitConfig, nil, []string{"bogus"}},
		{"diagnostics help", []string{"diagnostics", "--help"}, exitOK, []string{"Usage", "--json", defaultConfigPath}, nil},
		{"diagnostics unknown option", []string{"diagnostics", "--bogus"}, exitUsage, nil, []string{"bogus"}},
		{"diagnostics invalid config", []string{"diagnostics", "--config", invalid}, exitConfig, nil, []string{"bogus"}},
		{"status help", []string{"status", "--help"}, exitOK, []string{"Usage", "--json", defaultConfigPath}, nil},
		{"status unknown option", []string{"status", "--bogus"}, exitUsage, nil, []string{"bogus"}},
		{"status invalid config", []string{"status", "--config", invalid}, exitConfig, nil, []string{"bogus"}},
		{"inventory help", []string{"inventory", "--help"}, exitOK, []string{"Usage", "--json", "--table", defaultConfigPath}, nil},
		{"inventory without format", []string{"inventory", "--config", example}, exitUsage, nil, []string{"--json", "--table"}},
		{"inventory two formats", []string{"inventory", "--json", "--table", "--config", example}, exitUsage, nil, []string{"--json", "--table"}},
		{"inventory unknown option", []string{"inventory", "--json", "--bogus"}, exitUsage, nil, []string{"bogus"}},
		{"inventory extra argument", []string{"inventory", "--json", "extra"}, exitUsage, nil, []string{"extra"}},
		{"inventory invalid config", []string{"inventory", "--json", "--config", invalid}, exitConfig, nil, []string{"bogus"}},
		{"unknown command", []string{"bogus"}, exitUsage, nil, []string{"bogus"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if code := run(tt.args, &stdout, &stderr); code != tt.wantCode {
				t.Errorf("exit code = %d, want %d", code, tt.wantCode)
			}
			checkOutput(t, "stdout", stdout.String(), tt.wantStdout)
			checkOutput(t, "stderr", stderr.String(), tt.wantStderr)
		})
	}
}

// checkOutput requires every fragment, or an empty stream when none is given.
func checkOutput(t *testing.T, stream, got string, want []string) {
	t.Helper()
	if len(want) == 0 && got != "" {
		t.Errorf("%s = %q, want empty", stream, got)
	}
	for _, fragment := range want {
		if !strings.Contains(got, fragment) {
			t.Errorf("%s = %q, missing %q", stream, got, fragment)
		}
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("write refused") }

func TestRunReportsOutputFailure(t *testing.T) {
	for _, args := range [][]string{{"version"}, {"help"}} {
		var stderr bytes.Buffer
		if code := run(args, failingWriter{}, &stderr); code != exitFailure {
			t.Errorf("run(%q) = %d, want %d", args, code, exitFailure)
		}
		checkOutput(t, "stderr", stderr.String(), []string{"write refused"})
	}
}
