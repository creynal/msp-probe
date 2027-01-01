package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestShowConf(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.toml")
	const document = "# comment kept\nmode = \"local\"\n[inventory]\ninterfaces = [\"eth0\"]\nsegments = [\"192.168.1.0/24\"]\n"
	for _, tt := range []struct {
		document string
		code     int
		stderr   string
	}{
		{document, exitOK, ""},
		{document + "bogus = 1\n", exitConfig, "bogus"}, // shown all the same, to correct it
	} {
		if err := os.WriteFile(path, []byte(tt.document), 0o600); err != nil {
			t.Fatal(err)
		}
		var stdout, stderr bytes.Buffer
		code := run([]string{"show-conf", "--config", path}, &stdout, &stderr)
		// Only the file on the standard output: it can be used again.
		if code != tt.code || stdout.String() != tt.document || !strings.Contains(stderr.String(), tt.stderr) || tt.stderr == "" && stderr.Len() != 0 {
			t.Errorf("code %d, want %d\n%s%s", code, tt.code, &stdout, &stderr)
		}
	}
	var stdout, stderr bytes.Buffer
	if code := run([]string{"show-conf", "--config", path + ".missing"}, &stdout, &stderr); code != exitConfig || stdout.Len() != 0 || !strings.Contains(stderr.String(), "not found") {
		t.Errorf("missing: code %d, %s%s", code, &stdout, &stderr)
	}
}
