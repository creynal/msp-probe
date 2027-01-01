package config

import (
	"strings"
	"testing"
	"time"
)

func TestIdentification(t *testing.T) {
	cfg, err := Parse([]byte(minimal))
	if err != nil || cfg.Identification.Active() {
		t.Fatalf("active without a section: %v", err)
	}
	cfg, err = Parse([]byte(minimal + "\n[identification]\nenabled = true\n"))
	if err != nil {
		t.Fatal(err)
	}
	i := cfg.Identification
	if got := strings.Join(i.Protocols(), " "); !i.Active() || got != "ssh ipp http" || i.After.Duration != 24*time.Hour || i.Every.Duration != 168*time.Hour {
		t.Errorf("defaults: %q, %+v", got, i)
	}
	cfg, err = Parse([]byte(minimal + "\n[identification]\nenabled = true\nssh = false\nsmb = true\nrdp = true\n"))
	if got := strings.Join(cfg.Identification.Protocols(), " "); err != nil || got != "ipp http smb rdp" {
		t.Errorf("%q, %v", got, err)
	}
	cfg, err = Parse([]byte(minimal + "\n[identification]\nenabled = false\nsmb = true\n"))
	if err != nil || cfg.Identification.Active() {
		t.Errorf("active although disabled: %v", err)
	}
	if _, err := Load("../../examples/identification.toml"); err != nil {
		t.Errorf("example rejected: %v", err)
	}
}

func TestIdentificationRejected(t *testing.T) {
	for lines, want := range map[string]string{
		"smb = true": "identification.enabled: required",
		"enabled = true\nssh = false\nipp = false\nhttp = false": "identification: no protocol",
		"enabled = true\nafter = \"10m\"":                        "identification.after",
		"enabled = true\nafter = \"169h\"":                       "identification.after",
		"enabled = true\nevery = \"1h\"":                         "identification.every",
		"enabled = true\nevery = \"721h\"":                       "identification.every",
		"enabled = true\nhours = \"09:00-18:00\"":                "timezone: required",
		"enabled = true\ndays = [\"monday\"]":                    "identification.days",
		"enabled = true\nport = 22":                              "unknown key",
	} {
		if _, err := Parse([]byte(minimal + "\n[identification]\n" + lines + "\n")); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: err = %v, want %q", lines, err, want)
		}
	}
}
