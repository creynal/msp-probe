package config

import (
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

const minimal = `
mode = "local"
[inventory]
interfaces = ["eth0"]
segments = ["192.168.1.0/24"]
`

func TestParseMinimalAppliesDefaults(t *testing.T) {
	got, err := Parse([]byte(minimal))
	if err != nil {
		t.Fatal(err)
	}
	want := Config{
		Mode:    ModeLocal,
		Storage: Storage{StateDir: "/var/lib/probe"},
		Inventory: Inventory{
			Interfaces:  []string{"eth0"},
			Segments:    []Prefix{{netip.MustParsePrefix("192.168.1.0/24")}},
			RecentAfter: Duration{15 * time.Minute},
		},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v\nwant %+v", got, want)
	}
}

func TestParseFull(t *testing.T) {
	got, err := Parse([]byte(`
mode = "local"
[storage]
state_dir = "/srv/probe"
[inventory]
interfaces = ["eth0", "eth0.20"]
segments = ["10.0.0.0/16", "172.16.4.0/22", "fd00:1::/64"]
exclusions = ["10.0.0.1", "10.0.8.0/24", "fd00:1::5"]
recent_after = "1h30m"
`))
	if err != nil {
		t.Fatal(err)
	}
	if got.Storage.StateDir != "/srv/probe" || got.Inventory.RecentAfter.Duration != 90*time.Minute {
		t.Errorf("unexpected values: %+v", got)
	}
	if e := got.Inventory.Exclusions[0].Prefix; e != netip.MustParsePrefix("10.0.0.1/32") {
		t.Errorf("single address exclusion = %v", e)
	}
}

func TestParseRejects(t *testing.T) {
	inventory := func(lines string) string { return "mode = \"local\"\n[inventory]\n" + lines }
	segments := func(v string) string { return inventory("interfaces = [\"eth0\"]\nsegments = [" + v + "]") }
	interfaces := func(v string) string {
		return inventory("interfaces = [" + v + "]\nsegments = [\"192.168.1.0/24\"]")
	}
	tests := []struct{ name, doc, want string }{
		{"empty file", "", "mode"},
		{"syntax", "mode = ", "ligne 1"},
		{"duplicate key", "mode = \"local\"\n" + minimal, "mode"},
		{"missing mode", strings.Replace(minimal, `mode = "local"`, "", 1), "mode"},
		{"unsupported mode", strings.Replace(minimal, "local", "sync", 1), "sync"},
		{"unknown root key", "bogus = 1\n" + minimal, "bogus"},
		{"unknown nested key", minimal + "segmentz = []\n", "inventory.segmentz"},
		{"unknown table", minimal + "[snmp]\nenabled = true\n", "snmp"},
		{"wrong type", minimal + "recent_after = [1]\n", "ligne"},

		{"duration without unit", minimal + `recent_after = "15"`, "15"},
		{"duration garbage", minimal + `recent_after = "soon"`, "soon"},
		{"duration integer", minimal + `recent_after = 15`, "durée"},
		{"duration empty", minimal + `recent_after = ""`, "durée"},
		{"duration negative", minimal + `recent_after = "-5m"`, "recent_after"},
		{"duration zero", minimal + `recent_after = "0s"`, "recent_after"},
		{"duration too short", minimal + `recent_after = "59s"`, "recent_after"},
		{"duration too long", minimal + `recent_after = "169h"`, "recent_after"},

		{"no segment", segments(""), "segments"},
		{"segment malformed", segments(`"192.168.1.0/33"`), "192.168.1.0/33"},
		{"segment without length", segments(`"192.168.1.0"`), "192.168.1.0"},
		{"segment host bits", segments(`"192.168.1.7/24"`), "192.168.1.0/24"},
		{"segment everything", segments(`"0.0.0.0/0"`), "0.0.0.0/0"},
		{"segment public", segments(`"8.8.8.0/24"`), "8.8.8.0/24"},
		{"segment across private boundary", segments(`"192.0.0.0/8"`), "192.0.0.0/8"},
		{"segment loopback", segments(`"127.0.0.0/24"`), "127.0.0.0/24"},
		{"segment multicast", segments(`"224.0.0.0/24"`), "224.0.0.0/24"},
		{"segment link-local", segments(`"169.254.0.0/16"`), "169.254.0.0/16"},
		{"segment tailscale", segments(`"100.64.0.0/16"`), "100.64.0.0/16"},
		{"segment too wide", segments(`"10.0.0.0/8"`), "10.0.0.0/8"},
		{"segment ipv6 global", segments(`"2001:db8::/64"`), "2001:db8::/64"},
		{"segment ipv6 too wide", segments(`"fd00::/8"`), "fd00::/8"},
		{"segment ipv4-mapped", segments(`"::ffff:192.168.1.0/120"`), "::ffff:192.168.1.0/120"},
		{"segments overlap", segments(`"10.0.0.0/16", "10.0.1.0/24"`), "10.0.1.0/24"},
		{"exclusion malformed", minimal + `exclusions = ["printer"]`, "printer"},
		{"exclusion zone", minimal + `exclusions = ["fd00::1%eth0"]`, "fd00::1%eth0"},
		{"exclusion outside", minimal + `exclusions = ["192.168.2.1"]`, "192.168.2.1"},
		{"exclusion wider than segment", minimal + `exclusions = ["192.168.0.0/16"]`, "192.168.0.0/16"},

		{"no interface", interfaces(""), "interfaces"},
		{"interface empty", interfaces(`""`), "interfaces"},
		{"interface loopback", interfaces(`"lo"`), "lo"},
		{"interface wildcard", interfaces(`"eth*"`), "eth*"},
		{"interface path", interfaces(`"../eth0"`), "../eth0"},
		{"interface dot", interfaces(`".."`), ".."},
		{"interface too long", interfaces(`"abcdefghijklmnop"`), "abcdefghijklmnop"},
		{"interface duplicate", interfaces(`"eth0", "eth0"`), "eth0"},

		{"state dir relative", minimal + "[storage]\nstate_dir = \"data\"", "state_dir"},
		{"state dir empty", minimal + "[storage]\nstate_dir = \"\"", "state_dir"},
		{"state dir unclean", minimal + "[storage]\nstate_dir = \"/var/../etc\"", "state_dir"},
		{"state dir root", minimal + "[storage]\nstate_dir = \"/\"", "state_dir"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Parse([]byte(tt.doc))
			if err == nil {
				t.Fatal("accepted, want an error")
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error %q does not mention %q", err, tt.want)
			}
		})
	}
}

func TestParseReportsEveryProblem(t *testing.T) {
	_, err := Parse([]byte("mode = \"x\"\n[inventory]\ninterfaces = []\nsegments = [\"8.8.8.0/24\"]\n"))
	if err == nil {
		t.Fatal("accepted, want errors")
	}
	for _, want := range []string{"mode", "interfaces", "8.8.8.0/24"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not mention %q", err, want)
		}
	}
}

func TestLoad(t *testing.T) {
	if _, err := Load("../../examples/box-seule.toml"); err != nil {
		t.Errorf("box example rejected: %v", err)
	}
	dir := t.TempDir()
	if _, err := Load(filepath.Join(dir, "absent.toml")); err == nil {
		t.Error("missing file accepted")
	}
	if _, err := Load(dir); err == nil {
		t.Error("directory accepted")
	}
	big := filepath.Join(dir, "big.toml")
	if err := os.WriteFile(big, []byte(minimal+strings.Repeat("#", maxFileSize)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(big); err == nil || !strings.Contains(err.Error(), "volumineux") {
		t.Errorf("oversized file: err = %v", err)
	}
}
