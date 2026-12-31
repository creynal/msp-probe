package config

import (
	"errors"
	"io"
	"strings"
	"testing"
)

func TestComplete(t *testing.T) {
	sync := strings.Replace(minimal, "local", "sync", 1)
	full := Place{"ingest.example.test", "acme", "headquarters"}
	want := Sync{Host: full.Host, Customer: full.Customer, Site: full.Site}

	for name, doc := range map[string]string{
		"no section":       sync,
		"no final newline": strings.TrimSpace(sync) + "\n[sync]",
		"empty section":    sync + "\n [ sync ] # API\n\n[storage]\nmax_megabytes = 100\n",
		"windows lines":    strings.ReplaceAll(sync+"\n[sync]\n# comment\n", "\n", "\r\n"),
		"partial":          sync + "\n[sync]\nhost = \"ingest.example.test\"\nsite = 'headquarters'\n",
		"complete":         sync + "\n[sync]\nhost = \"ingest.example.test\"\ncustomer = \"acme\"\nsite = \"headquarters\"\n",
	} {
		text, err := Complete([]byte(doc), full, nil)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if cfg, err := Parse(text); err != nil || cfg.Sync != want {
			t.Errorf("%s: %+v, %v in\n%s", name, cfg.Sync, err, text)
		}
		again, err := Complete(text, Place{}, func(string) (string, error) { t.Errorf("%s: asked again", name); return "", io.EOF })
		if err != nil || string(again) != string(text) {
			t.Errorf("%s: changed again: %v", name, err)
		}
	}

	// Questions only for what is missing, repeated until the answer is valid.
	var asked []string
	answers := []string{"https://ingest.example.test", " ingest.example.test ", "Acme", "acme"}
	text, err := Complete([]byte(sync), Place{Site: "headquarters"}, func(question string) (string, error) {
		asked = append(asked, question)
		return answers[len(asked)-1], nil
	})
	if cfg, parseErr := Parse(text); err != nil || parseErr != nil || cfg.Sync != want || len(asked) != 4 {
		t.Errorf("%+v, %v, %v, questions %q", cfg.Sync, err, parseErr, asked)
	}
	if !strings.Contains(asked[0], "API") || !strings.Contains(asked[1], "expected") || !strings.Contains(asked[2], "Customer") {
		t.Errorf("questions = %q", asked)
	}

	// Without an answer, the validation tells what is missing.
	text, err = Complete([]byte(sync), Place{}, func(string) (string, error) { return "", io.EOF })
	if _, parseErr := Parse(text); err != nil || parseErr == nil || !strings.Contains(parseErr.Error(), "sync.customer") {
		t.Errorf("no answer: %v, %v", err, parseErr)
	}
	stop := errors.New("stop")
	if _, err := Complete([]byte(sync), Place{}, func(string) (string, error) { return "", stop }); !errors.Is(err, stop) {
		t.Errorf("failed question: %v", err)
	}

	// Nothing is asked in local mode, or for a document that is invalid anyway.
	for _, doc := range []string{minimal, "mode = ", ""} {
		if text, err := Complete([]byte(doc), Place{}, func(string) (string, error) { t.Error("asked"); return "", io.EOF }); err != nil || string(text) != doc {
			t.Errorf("%q: %q, %v", doc, text, err)
		}
	}
	for _, tt := range []struct {
		doc   string
		given Place
		want  string
	}{
		{minimal, full, "mode"},
		{sync + "\n[sync]\ncustomer = \"other\"\n", full, "sync.customer"},
		{sync, Place{Site: "a\"\nmode = \"local"}, "sync.site"},
		{sync, Place{Host: "ingest.example.test:443"}, "sync.host"},
	} {
		if _, err := Complete([]byte(tt.doc), tt.given, nil); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%+v: err = %v, want %q", tt.given, err, tt.want)
		}
	}
}
