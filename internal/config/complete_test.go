package config

import (
	"errors"
	"io"
	"reflect"
	"strings"
	"testing"
)

var place = map[string]string{"sync.host": "ingest.example.test", "sync.customer": "acme", "sync.site": "headquarters"}

// lan detects always the same machine.
var lan = Detector{
	Interface: func() string { return "enp3s0" },
	Segments: func(names []string) []string {
		if reflect.DeepEqual(names, []string{"enp3s0"}) {
			return []string{"192.168.7.0/24"}
		}
		return nil
	},
}

func TestCompletePlace(t *testing.T) {
	sync := strings.Replace(minimal, "local", "sync", 1)
	want := Sync{Host: "ingest.example.test", Customer: "acme", Site: "headquarters"}
	never := func(string) (string, error) { t.Error("asked"); return "", io.EOF }

	for name, doc := range map[string]string{
		"no section":       sync,
		"no final newline": strings.TrimSpace(sync) + "\n[sync]",
		"empty section":    sync + "\n [ sync ] # API\n\n[storage]\nmax_megabytes = 100\n",
		"windows lines":    strings.ReplaceAll(sync+"\n[sync]\n# comment\n", "\n", "\r\n"),
		"partial":          sync + "\n[sync]\nhost = \"ingest.example.test\"\nsite = 'headquarters'\n",
		"inline table":     "sync = {site = \"headquarters\"}\n" + sync,
		"dotted key":       "sync.site = \"headquarters\"\n" + sync,
		"header in a text": sync + "\n[directory]\nbase_dn = '''\n[sync]\n'''\n",
	} {
		text, _, err := Complete([]byte(doc), Request{Given: place})
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if name == "header in a text" { // refused by Parse for another reason
			if strings.Count(string(text), "acme") != 1 || !strings.Contains(string(text), "[sync]\ncustomer") && !strings.Contains(string(text), "[sync]\nhost") {
				t.Errorf("%s:\n%s", name, text)
			}
			continue
		}
		if cfg, err := Parse(text); err != nil || cfg.Sync != want {
			t.Errorf("%s: %+v, %v in\n%s", name, cfg.Sync, err, text)
		}
		again, _, err := Complete(text, Request{Given: place})
		if err != nil || string(again) != string(text) {
			t.Errorf("%s: changed again: %v", name, err)
		}
	}

	// A document that is invalid anyway is left to Parse.
	if text, _, err := Complete([]byte("mode = "), Request{Ask: never}); err != nil || string(text) != "mode = " {
		t.Errorf("invalid: %q, %v", text, err)
	}
	for _, tt := range []struct {
		doc   string
		given map[string]string
		want  string
	}{
		{minimal, place, "mode"},
		{sync, map[string]string{"sync.site": "a\"\nmode = \"local"}, "sync.site"},
		{sync, map[string]string{"sync.site": "Head Quarters"}, "sync.site"},
		{sync, map[string]string{"sync.host": "ingest.example.test:443"}, "sync.host"},
		{sync, map[string]string{"mode": "remote"}, "mode"},
		{sync, map[string]string{"inventory.interfaces": "lo"}, "inventory.interfaces"},
		{sync, map[string]string{"inventory.segments": "8.8.8.0/24"}, "inventory.segments"},
		{sync, map[string]string{"inventory.segments": "192.168.1.4/24"}, "192.168.1.0/24"},
		{sync, map[string]string{"storage.max_megabytes": "1"}, "storage.max_megabytes"},
	} {
		if _, _, err := Complete([]byte(tt.doc), Request{Given: tt.given}); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%+v: err = %v, want %q", tt.given, err, tt.want)
		}
	}
}

func sources(settings []Setting) map[string]string {
	m := make(map[string]string)
	for _, s := range settings {
		m[s.Key] = s.Value + " < " + s.Source
	}
	return m
}

// TestCompletePrecedence: command line, then file, then default.
func TestCompletePrecedence(t *testing.T) {
	doc := `# kept unless a value is replaced
mode = "sync"
[inventory]
interfaces = ["eth1"]
segments = ["10.1.0.0/24"]
recent_after = "20m"
[sync]
host = "ingest.example.test"
customer = "other"
[[links]]
name = "box"
path = "lan"
protocol = "icmp"
target = "10.1.0.1"
`
	given := map[string]string{"sync.customer": "acme", "sync.site": "headquarters", "inventory.exclusions": "10.1.0.9, 10.1.0.64/28"}
	text, settings, err := Complete([]byte(doc), Request{Given: given, Detect: lan})
	if err != nil {
		t.Fatal(err)
	}
	got, err := Parse(text)
	if err != nil {
		t.Fatalf("%v in\n%s", err, text)
	}
	want, err := Parse([]byte(strings.NewReplacer("\"other\"", "\"acme\"\nsite = \"headquarters\"", "recent_after", "exclusions = [\"10.1.0.9\", \"10.1.0.64/28\"]\nrecent_after").Replace(doc)))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
	wantSources := map[string]string{
		"mode": "sync < file", "sync.host": "ingest.example.test < file", "sync.customer": "acme < command line", "sync.site": "headquarters < command line",
		"inventory.interfaces": "eth1 < file", "inventory.segments": "10.1.0.0/24 < file", "inventory.exclusions": "10.1.0.9, 10.1.0.64/28 < command line",
		"storage.max_megabytes": "500 < default",
	}
	if m := sources(settings); !reflect.DeepEqual(m, wantSources) {
		t.Errorf("settings = %v", m)
	}
	// Once more, on the result: nothing is replaced.
	if again, _, err := Complete(text, Request{Given: given, Detect: lan}); err != nil || string(again) != string(text) {
		t.Errorf("changed again: %v\n%s", err, again)
	}

	// The option for local mode removes the section that this mode refuses.
	text, _, err = Complete([]byte(doc), Request{Given: map[string]string{"mode": "local"}})
	if cfg, parseErr := Parse(text); err != nil || parseErr != nil || cfg.Mode != ModeLocal || len(cfg.Links) != 1 {
		t.Errorf("local: %+v, %v, %v", cfg, err, parseErr)
	}
}

func TestCompleteDefaults(t *testing.T) {
	// Without a file, the options are enough.
	text, settings, err := Complete(nil, Request{Given: place, Detect: lan})
	cfg, parseErr := Parse(text)
	if err != nil || parseErr != nil || cfg.Mode != ModeSync || cfg.Inventory.Interfaces[0] != "enp3s0" || cfg.Inventory.Segments[0].String() != "192.168.7.0/24" {
		t.Errorf("%+v, %v, %v", cfg, err, parseErr)
	}
	if s := sources(settings); s["inventory.interfaces"] != "enp3s0 < detected" || s["mode"] != "sync < default" {
		t.Errorf("settings = %v", s)
	}
	// Nothing is guessed: what cannot be detected is missing.
	text, _, err = Complete(nil, Request{Given: map[string]string{"mode": "local", "inventory.interfaces": "eth9"}, Detect: lan})
	if _, parseErr := Parse(text); err != nil || parseErr == nil || !strings.Contains(parseErr.Error(), "inventory.segments") {
		t.Errorf("not detected: %v, %v", err, parseErr)
	}
	text, _, err = Complete(nil, Request{Detect: lan})
	if _, parseErr := Parse(text); err != nil || parseErr == nil || !strings.Contains(parseErr.Error(), "sync.customer") {
		t.Errorf("no customer: %v, %v", err, parseErr)
	}
}

func TestCompleteQuestions(t *testing.T) {
	var asked []string
	answer := func(answers ...string) func(string) (string, error) {
		asked = nil
		return func(question string) (string, error) {
			asked = append(asked, question)
			if len(asked) > len(answers) {
				return "", io.EOF
			}
			return answers[len(asked)-1] + "\n", nil
		}
	}
	// Enter accepts the default, and a wrong slug is corrected.
	text, settings, err := Complete(nil, Request{Given: map[string]string{"sync.customer": "acme"}, Detect: lan,
		Ask: answer("", "https://ingest.example.test", " ingest.example.test ", "Siège  Général", "", "", "", "192.168.7.9")})
	cfg, parseErr := Parse(text)
	if err != nil || parseErr != nil {
		t.Fatalf("%v, %v, questions %q", err, parseErr, asked)
	}
	if cfg.Sync != (Sync{Host: "ingest.example.test", Customer: "acme", Site: "siege-general"}) || cfg.Inventory.Exclusions[0].String() != "192.168.7.9/32" {
		t.Errorf("%+v", cfg)
	}
	if len(asked) != 8 || !strings.Contains(asked[0], "[sync]") || !strings.Contains(asked[2], "Not valid") || !strings.Contains(asked[4], "[siege-general]") || !strings.Contains(asked[5], "[enp3s0]") || !strings.Contains(asked[6], "[192.168.7.0/24]") {
		t.Errorf("questions = %q", asked)
	}
	if s := sources(settings); s["sync.site"] != "siege-general < answer" || s["inventory.interfaces"] != "enp3s0 < detected" || s["storage.max_megabytes"] != "500 < default" {
		t.Errorf("settings = %v", s)
	}
	// Everything answered was recorded: nothing left to ask.
	if again, _, err := Complete(text, Request{Detect: lan, Ask: answer()}); err != nil || string(again) != string(text) || len(asked) != 0 {
		t.Errorf("asked again: %q, %v", asked, err)
	}

	// An interruption is never an agreement with the defaults.
	if _, _, err := Complete(nil, Request{Given: place, Detect: lan, Ask: answer("")}); err == nil || !strings.Contains(err.Error(), "inventory.interfaces") {
		t.Errorf("interrupted: %v", err)
	}
	stop := errors.New("stop")
	if _, _, err := Complete(nil, Request{Ask: func(string) (string, error) { return "", stop }}); !errors.Is(err, stop) {
		t.Errorf("failed question: %v", err)
	}
}
