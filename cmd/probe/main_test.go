package main

import (
	"bytes"
	"errors"
	"runtime"
	"strings"
	"testing"
)

func TestRun(t *testing.T) {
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
