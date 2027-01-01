package config

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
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
		Storage: Storage{StateDir: "/var/lib/probe", MaxMegabytes: 500},
		Inventory: Inventory{
			Interfaces:  []string{"eth0"},
			Segments:    []Prefix{{netip.MustParsePrefix("192.168.1.0/24")}},
			RecentAfter: Duration{15 * time.Minute},
		},
		Verification:   Verification{DiscoveryEvery: Duration{24 * time.Hour}, PerSecond: 5},
		ReverseDNS:     ReverseDNS{Every: Duration{24 * time.Hour}},
		Directory:      Directory{Every: Duration{6 * time.Hour}},
		DHCPWindows:    DHCPWindows{MaxAge: Duration{24 * time.Hour}},
		Identification: defaultIdentification(),
	}
	if got.Verification.Enabled() || got.ReverseDNS.Server.IsValid() || got.Directory.Enabled() || got.DHCPWindows.Enabled() || got.Identification.Active() || len(got.Throughput) > 0 {
		t.Error("the minimal configuration may send traffic")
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
max_megabytes = 50
[inventory]
interfaces = ["eth0", "eth0.20"]
segments = ["10.0.0.0/16", "172.16.4.0/22", "fd00:1::/64"]
exclusions = ["10.0.0.1", "10.0.8.0/24", "fd00:1::5"]
recent_after = "1h30m"
[verification]
known_every = "5m"
discovery_segments = ["10.0.4.0/22"]
discovery_every = "12h"
max_per_second = 20
[reverse_dns]
server = "10.0.0.1"
every = "1h"
`))
	if err != nil {
		t.Fatal(err)
	}
	if got.Storage != (Storage{StateDir: "/srv/probe", MaxMegabytes: 50}) || got.Inventory.RecentAfter.Duration != 90*time.Minute {
		t.Errorf("unexpected values: %+v", got)
	}
	if e := got.Inventory.Exclusions[0].Prefix; e != netip.MustParsePrefix("10.0.0.1/32") {
		t.Errorf("single address exclusion = %v", e)
	}
	if v := got.Verification; !v.Enabled() || v.KnownEvery.Duration != 5*time.Minute || len(v.DiscoverySegments) != 1 || v.PerSecond != 20 {
		t.Errorf("verification = %+v", v)
	}
	if got.ReverseDNS.Server.Addr != netip.MustParseAddr("10.0.0.1") {
		t.Errorf("reverse_dns = %+v", got.ReverseDNS)
	}
}

func TestParseRejects(t *testing.T) {
	inventory := func(lines string) string { return "mode = \"local\"\n[inventory]\n" + lines }
	segments := func(v string) string { return inventory("interfaces = [\"eth0\"]\nsegments = [" + v + "]") }
	interfaces := func(v string) string {
		return inventory("interfaces = [" + v + "]\nsegments = [\"192.168.1.0/24\"]")
	}
	link := func(name, path, protocol, target, more string) string {
		return fmt.Sprintf("%s\n[[links]]\nname = %q\npath = %q\nprotocol = %q\ntarget = %q\n%s\n", minimal, name, path, protocol, target, more)
	}
	transmission := func(host, more string) string {
		return fmt.Sprintf("%s\n[sync]\nhost = %q\ncustomer = \"acme\"\nsite = \"headquarters\"\n%s\n", strings.Replace(minimal, "local", "sync", 1), host, more)
	}
	place := func(customer, site string) string {
		return fmt.Sprintf("%s\n[sync]\nhost = \"ingest.example.test\"\ncustomer = %q\nsite = %q\n", strings.Replace(minimal, "local", "sync", 1), customer, site)
	}
	tests := []struct{ name, doc, want string }{
		{"empty file", "", "mode"},
		{"syntax", "mode = ", "line 1"},
		{"duplicate key", "mode = \"local\"\n" + minimal, "mode"},
		{"missing mode", strings.Replace(minimal, `mode = "local"`, "", 1), "mode"},
		{"unsupported mode", strings.Replace(minimal, "local", "cloud", 1), "cloud"},
		{"sync without section", strings.Replace(minimal, "local", "sync", 1), "sync.host"},
		{"sync in local mode", minimal + "[sync]\nhost = \"ingest.example.test\"\n", "sync: section"},
		{"sync without customer", place("", "headquarters"), "sync.customer"},
		{"sync without site", place("acme", ""), "sync.site"},
		{"sync customer in capitals", place("Acme", "headquarters"), "sync.customer"},
		{"sync customer with an accent", place("société", "headquarters"), "sync.customer"},
		{"sync site with a space", place("acme", "head quarters"), "sync.site"},
		{"sync site with two hyphens", place("acme", "head--quarters"), "sync.site"},
		{"sync site with a final hyphen", place("acme", "headquarters-"), "sync.site"},
		{"sync site too long", place("acme", strings.Repeat("a", 64)), "sync.site"},
		{"sync with both credentials", transmission("ingest.example.test", "client_cert = \"/c\"\nclient_key = \"/k\"\ntoken_file = \"/t\""), "mutually exclusive"},
		{"sync without key", transmission("ingest.example.test", "client_cert = \"/c\""), "client_key"},
		{"sync relative path", transmission("ingest.example.test", "token_file = \"token\""), "sync.token_file"},
		{"sync url", transmission("https://ingest.example.test", "token_file = \"/t\""), "sync.host"},
		{"sync port", transmission("ingest.example.test:8443", "token_file = \"/t\""), "sync.host"},
		{"sync address", transmission("100.64.0.1", "token_file = \"/t\""), "sync.host"},
		{"sync short name", transmission("ingest", "token_file = \"/t\""), "sync.host"},
		{"sync secret in the file", transmission("ingest.example.test", "token = \"hunter2\""), "sync.token"},
		{"unknown root key", "bogus = 1\n" + minimal, "bogus"},
		{"unknown nested key", minimal + "segmentz = []\n", "inventory.segmentz"},
		{"link without name", link("", "lan", "icmp", "192.168.1.1", ""), "links[1]"},
		{"link name", link("Box 1", "lan", "icmp", "192.168.1.1", ""), "Box 1"},
		{"link duplicate", link("a", "lan", "icmp", "192.168.1.1", "") + strings.TrimPrefix(link("a", "lan", "icmp", "192.168.1.1", ""), minimal), "duplicate"},
		{"link path", link("a", "wan", "icmp", "192.168.1.1", ""), "wan"},
		{"link protocol", link("a", "lan", "tcp", "192.168.1.1", ""), "tcp"},
		{"link unknown key", link("a", "lan", "icmp", "192.168.1.1", "bogus = 1"), "links.bogus"},
		{"icmp name", link("a", "lan", "icmp", "box.lan", ""), "box.lan"},
		{"lan outside", link("a", "lan", "icmp", "192.168.2.1", ""), "192.168.2.1"},
		{"target broadcast", link("a", "lan", "icmp", "192.168.1.255", ""), "192.168.1.255"},
		{"target network", link("a", "internet", "icmp", "192.168.1.0", ""), "192.168.1.0"},
		{"target loopback", link("a", "internet", "icmp", "127.0.0.1", ""), "127.0.0.1"},
		{"target multicast", link("a", "internet", "icmp", "224.0.0.251", ""), "224.0.0.251"},
		{"target limited broadcast", link("a", "internet", "icmp", "255.255.255.255", ""), "255.255.255.255"},
		{"target link-local", link("a", "internet", "icmp", "fe80::1", ""), "fe80::1"},
		{"target mapped", link("a", "internet", "icmp", "::ffff:127.0.0.1", ""), "127.0.0.1"},
		{"target tailscale", link("a", "vpn", "icmp", "100.100.1.1", ""), "Tailscale"},
		{"target excluded", strings.Replace(link("a", "lan", "icmp", "192.168.1.9", ""), "[[links]]", "exclusions = [\"192.168.1.9\"]\n[[links]]", 1), "is excluded"},
		{"dns without query", link("a", "lan", "dns", "192.168.1.1", ""), "query"},
		{"dns bad query", link("a", "lan", "dns", "192.168.1.1", `query = "a b"`), "query"},
		{"dns empty label", link("a", "lan", "dns", "192.168.1.1", `query = "a..b"`), "query"},
		{"query without dns", link("a", "lan", "icmp", "192.168.1.1", `query = "a.b"`), "query"},
		{"https plain", link("a", "internet", "https", "http://example.com/", ""), "https://"},
		{"https account", link("a", "internet", "https", "https://me:secret@example.com/", ""), "account"},
		{"https parameter", link("a", "internet", "https", "https://example.com/?key=secret", ""), "parameter"},
		{"https port", link("a", "internet", "https", "https://example.com:70000/", ""), "port"},
		{"https loopback", link("a", "internet", "https", "https://[::1]/", ""), "::1"},
		{"https host", link("a", "internet", "https", "https://exa$mple/", ""), "host name"},
		{"icmp too often", link("a", "lan", "icmp", "192.168.1.1", `every = "4s"`), "every"},
		{"https too often", link("a", "internet", "https", "https://example.com/", `every = "29s"`), "every"},
		{"link too rare", link("a", "lan", "icmp", "192.168.1.1", `every = "61m"`), "every"},
		{"timeout too long", link("a", "lan", "icmp", "192.168.1.1", "every = \"10s\"\ntimeout = \"10s\""), "timeout"},
		{"timeout negative", link("a", "lan", "icmp", "192.168.1.1", `timeout = "-1s"`), "timeout"},
		{"link interface", link("a", "lan", "icmp", "192.168.1.1", `interface = "lo"`), "lo"},
		{"unknown table", minimal + "[printers]\nenabled = true\n", "printers"},
		{"wrong type", minimal + "recent_after = [1]\n", "line"},

		{"duration without unit", minimal + `recent_after = "15"`, "15"},
		{"duration garbage", minimal + `recent_after = "soon"`, "soon"},
		{"duration integer", minimal + `recent_after = 15`, "duration"},
		{"duration empty", minimal + `recent_after = ""`, "duration"},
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

		{"known too often", minimal + "[verification]\nknown_every = \"59s\"", "known_every"},
		{"known negative", minimal + "[verification]\nknown_every = \"-5m\"", "known_every"},
		{"discovery outside", minimal + "[verification]\ndiscovery_segments = [\"192.168.2.0/24\"]", "192.168.2.0/24"},
		{"discovery too wide", "mode = \"local\"\n[inventory]\ninterfaces = [\"eth0\"]\nsegments = [\"10.0.0.0/16\"]\n[verification]\ndiscovery_segments = [\"10.0.0.0/21\"]", "10.0.0.0/21"},
		{"discovery ipv6", "mode = \"local\"\n[inventory]\ninterfaces = [\"eth0\"]\nsegments = [\"fd00:1::/64\"]\n[verification]\ndiscovery_segments = [\"fd00:1::/120\"]", "IPv4"},
		{"discovery overlap", minimal + "[verification]\ndiscovery_segments = [\"192.168.1.0/24\", \"192.168.1.0/25\"]", "overlap"},
		{"discovery too often", minimal + "[verification]\ndiscovery_every = \"59m\"", "discovery_every"},
		{"rate zero", minimal + "[verification]\nmax_per_second = 0", "max_per_second"},
		{"rate too high", minimal + "[verification]\nmax_per_second = 21", "max_per_second"},
		{"public resolver", minimal + "[reverse_dns]\nserver = \"8.8.8.8\"", "8.8.8.8"},
		{"resolver name", minimal + "[reverse_dns]\nserver = \"box.lan\"", "box.lan"},
		{"resolver too often", minimal + "[reverse_dns]\nevery = \"1m\"", "reverse_dns.every"},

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

func TestLinkSecretsAreNotQuoted(t *testing.T) {
	_, err := Parse([]byte(minimal + "[[links]]\nname = \"a\"\npath = \"internet\"\nprotocol = \"https\"\ntarget = \"https://me:hunter2@example.com/?hunter2\"\n"))
	if err == nil || strings.Contains(err.Error(), "hunter2") {
		t.Errorf("err = %v", err)
	}
}

func TestSync(t *testing.T) {
	// The example leaves to the installation what differs between sites.
	text, err := ReadFile("../../examples/sync.toml")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(text); err == nil || !strings.Contains(err.Error(), "sync.customer") {
		t.Errorf("incomplete example: %v", err)
	}
	if text, _, err = Complete(text, Request{Given: map[string]string{"sync.host": "ingest.example.ts.net", "sync.customer": "acme", "sync.site": "headquarters"}}); err != nil {
		t.Fatal(err)
	}
	cfg, err := Parse(text)
	if err != nil {
		t.Fatal(err)
	}
	// No certificate nor token: the private network identifies the probe.
	want := Sync{Host: "ingest.example.ts.net", Customer: "acme", Site: "headquarters"}
	if cfg.Mode != ModeSync || cfg.Sync != want {
		t.Errorf("sync = %+v", cfg.Sync)
	}
	// A secret pasted at the wrong place is not repeated.
	_, err = Parse([]byte(strings.Replace(minimal, "local", "sync", 1) + "[sync]\nhost = \"https://me:hunter2@x.test\"\ntoken_file = \"hunter2\"\n"))
	if err == nil || strings.Contains(err.Error(), "hunter2") {
		t.Errorf("err = %v", err)
	}
}

func TestSNMP(t *testing.T) {
	cfg, err := Load("../../examples/snmp.toml")
	if err != nil {
		t.Fatal(err)
	}
	at := func(ip string) Address { return Address{netip.MustParseAddr(ip)} }
	want := []SNMP{
		{Name: "switch-floor-1", Address: at("192.168.1.2"), Version: "3", User: "probe-read", AuthProtocol: "sha256", PrivProtocol: "aes",
			AuthFile: "/etc/probe/switch-auth", PrivFile: "/etc/probe/switch-priv", Tables: true, Every: Duration{5 * time.Minute}},
		{Name: "old-switch", Address: at("192.168.1.3"), Version: "2c", CommunityFile: "/etc/probe/switch-community", Every: Duration{10 * time.Minute}},
	}
	if !slices.Equal(cfg.SNMP, want) {
		t.Errorf("snmp = %+v", cfg.SNMP)
	}
	const v3 = `[[snmp]]
name = "a"
address = "10.0.0.1"
user = "u"
auth_password_file = "/a"
priv_password_file = "/p"
`
	const v2 = `[[snmp]]
name = "b"
address = "10.0.0.2"
version = "2c"
community_file = "/c"
`
	if _, err := Parse([]byte(minimal + v3 + v2)); err != nil {
		t.Fatal(err)
	}
	many := ""
	for i := range maxSNMP + 1 {
		many += strings.NewReplacer(`"b"`, fmt.Sprintf(`"b%d"`, i), "10.0.0.2", fmt.Sprintf("10.0.1.%d", i+1)).Replace(v2)
	}
	for _, tt := range []struct{ text, old, new, want string }{
		{v3, `"a"`, `"Hunter2 switch"`, "name"},
		{v3 + v2, `"b"`, `"a"`, "duplicate"},
		{v3 + v2, "10.0.0.2", "10.0.0.1", "duplicate"},
		{v3, "10.0.0.1", "8.8.8.8", "address"},
		{v3, "10.0.0.1", "127.0.0.1", "address"},
		{v3, "10.0.0.1", "192.168.1.255", "address"},
		{v3, `address = "10.0.0.1"`, "", "address"},
		{v3, `user = "u"`, "", "user"},
		{v3, `user = "u"`, "version = \"1\"", "version"},
		{v3, `user = "u"`, "user = \"u\"\nauth_protocol = \"md5\"", "auth_protocol"},
		{v3, `user = "u"`, "user = \"u\"\npriv_protocol = \"des\"", "priv_protocol"},
		{v3, `"/a"`, `"hunter2"`, "auth_password_file"},
		{v3, `"/p"`, `"hunter2"`, "priv_password_file"},
		{v3, `user = "u"`, "user = \"u\"\ncommunity_file = \"/c\"", "community_file"}, // 2c is never implied
		{v2, `"/c"`, `"hunter2"`, "community_file"},
		{v2, `"/c"`, "\"/c\"\nuser = \"hunter2\"", "version"},
		{v2, `"/c"`, "\"/c\"\ncommunity = \"hunter2\"", "community"},
		{v2, `"/c"`, "\"/c\"\nevery = \"59s\"", "every"},
		{v2, `"/c"`, "\"/c\"\nevery = \"61m\"", "every"},
		{many, "", "", "at most"},
	} {
		_, err := Parse([]byte(minimal + strings.Replace(tt.text, tt.old, tt.new, 1)))
		if err == nil || !strings.Contains(err.Error(), tt.want) || strings.Contains(strings.ToLower(err.Error()), "hunter2") {
			t.Errorf("%s: %v, want %s", tt.new, err, tt.want)
		}
	}
	excluded := minimal + "exclusions = [\"10.0.0.1\"]\n" + v3
	if _, err := Parse([]byte(excluded)); err == nil || !strings.Contains(err.Error(), "is excluded") {
		t.Errorf("excluded device: %v", err)
	}
}

func TestDirectory(t *testing.T) {
	cfg, err := Load("../../examples/directory.toml")
	if err != nil {
		t.Fatal(err)
	}
	dc := Address{netip.MustParseAddr("192.168.1.10")}
	want := Directory{Server: "dc1.example.lan", Address: dc, CAFile: "/etc/probe/ad-ca.pem", BaseDN: "OU=Computers,DC=example,DC=lan",
		User: "probe-read@example.lan", PasswordFile: "/etc/probe/ad-password", DNSServer: dc, Every: Duration{6 * time.Hour}}
	if !cfg.Directory.Enabled() || cfg.Directory != want {
		t.Errorf("directory = %+v", cfg.Directory)
	}
	const section = `[directory]
server = "dc1.corp.test"
address = "10.0.0.1"
base_dn = "DC=corp,DC=test"
bind_user = "a@corp.test"
password_file = "/p"
`
	if _, err := Parse([]byte(minimal + section)); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct{ old, new, want string }{
		{`"dc1.corp.test"`, `"ldaps://hunter2.corp.test"`, "directory.server"},
		{`"dc1.corp.test"`, `"10.0.0.1"`, "directory.server"},
		{`"dc1.corp.test"`, `"dc1"`, "directory.server"},
		{`"10.0.0.1"`, `"8.8.8.8"`, "directory.address"},
		{`"10.0.0.1"`, `"127.0.0.1"`, "directory.address"},
		{`address = "10.0.0.1"`, ``, "directory.address"},
		{`"DC=corp,DC=test"`, `"corp.test"`, "directory.base_dn"},
		{`"DC=corp,DC=test"`, `""`, "directory.base_dn"},
		{`"a@corp.test"`, `"hunter2"`, "directory.bind_user"},
		{`"a@corp.test"`, `""`, "directory.bind_user"},
		{`"/p"`, `"hunter2"`, "directory.password_file"},
		{`"/p"`, "\"/p\"\nca_file = \"ca\"", "directory.ca_file"},
		{`"/p"`, "\"/p\"\ndns_server = \"1.1.1.1\"", "directory.dns_server"},
		{`"/p"`, "\"/p\"\nevery = \"59m\"", "directory.every"},
		{`"/p"`, "\"/p\"\npassword = \"hunter2\"", "directory.password"},
	} {
		_, err := Parse([]byte(minimal + strings.Replace(section, tt.old, tt.new, 1)))
		if err == nil || !strings.Contains(err.Error(), tt.want) || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%s: %v, want %s", tt.new, err, tt.want)
		}
	}
}

func TestDHCPWindows(t *testing.T) {
	cfg, err := Load("../../examples/dhcp-windows.toml")
	if err != nil {
		t.Fatal(err)
	}
	networks := func(list ...string) (out []Prefix) {
		for _, p := range list {
			out = append(out, Prefix{netip.MustParsePrefix(p)})
		}
		return out
	}
	want := DHCPWindows{File: "/etc/probe/dhcp-windows.csv", Scopes: networks("192.168.1.0/24", "192.168.20.0/24"), MaxAge: Duration{24 * time.Hour}}
	if !cfg.DHCPWindows.Enabled() || !reflect.DeepEqual(cfg.DHCPWindows, want) {
		t.Errorf("dhcp_windows = %+v", cfg.DHCPWindows)
	}
	mixed := strings.Replace(minimal, `"192.168.1.0/24"`, `"192.168.1.0/24", "fd00::/64"`, 1)
	const section = "[dhcp_windows]\nfile = \"/f\"\n"
	if cfg, err := Parse([]byte(mixed + section)); err != nil || !slices.Equal(cfg.DHCPWindows.Scopes, networks("192.168.1.0/24")) {
		t.Errorf("default scopes = %v, %v", cfg.DHCPWindows.Scopes, err)
	}
	for _, tt := range []struct{ document, want string }{
		{minimal + "[dhcp_windows]\nfile = \"f\"\n", "dhcp_windows.file"},
		{minimal + "[dhcp_windows]\nmax_age = \"2h\"\n", "dhcp_windows.file"},
		{minimal + "[dhcp_windows]\nscopes = [\"10.0.0.0/24\"]\n", "dhcp_windows.file"},
		{minimal + section + "max_age = \"59m\"\n", "dhcp_windows.max_age"},
		{minimal + section + "max_age = \"169h\"\n", "dhcp_windows.max_age"},
		{minimal + section + "max_age = \"0s\"\n", "dhcp_windows.max_age"},
		{minimal + section + "scopes = []\n", "dhcp_windows.scopes"},
		{minimal + section + "scopes = [\"fd00::/64\"]\n", "dhcp_windows.scopes"},
		{minimal + section + "scopes = [\"8.8.8.0/24\"]\n", "dhcp_windows.scopes"},
		{minimal + section + "scopes = [\"10.0.0.0/8\"]\n", "dhcp_windows.scopes"},
		{minimal + section + "scopes = [\"10.0.0.0/16\", \"10.0.1.0/24\"]\n", "overlap"},
		{minimal + section + "server = \"dhcp1\"\n", "dhcp_windows.server"},
		{strings.Replace(minimal, "192.168.1.0/24", "fd00::/64", 1) + section, "dhcp_windows.scopes"},
	} {
		if _, err := Parse([]byte(tt.document)); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: %v, want %s", tt.document, err, tt.want)
		}
	}
}

func TestThroughput(t *testing.T) {
	const section = "[[throughput]]\nname = \"a\"\npath = \"internet\"\ntarget = \"https://files.test/a\"\n"
	cfg, err := Parse([]byte(minimal + section))
	want := Throughput{Name: "a", Path: "internet", Target: "https://files.test/a", Every: Duration{24 * time.Hour}, MaxMegabytes: 50, MaxDuration: Duration{10 * time.Second}}
	if err != nil || len(cfg.Throughput) != 1 || !reflect.DeepEqual(cfg.Throughput[0], want) {
		t.Fatalf("%+v, %v", cfg.Throughput, err)
	}
	for every, want := range map[time.Duration]int{time.Hour: 1200, 7 * time.Hour: 200, 24 * time.Hour: 50, 168 * time.Hour: 50} {
		if got := (Throughput{Every: Duration{every}, MaxMegabytes: 50}).DailyMegabytes(); got != want {
			t.Errorf("every %v: %d MB a day, want %d", every, got, want)
		}
	}
	replaced := func(old, new string) string { return minimal + strings.Replace(section, old, new, 1) }
	synchronized := strings.Replace(minimal, `"local"`, `"sync"`, 1) + "[sync]\nhost = \"files.test\"\ncustomer = \"a\"\nsite = \"b\"\n"
	for _, tt := range []struct{ document, want string }{
		{replaced(`"a"`, `"A b"`), "name"},
		{minimal + section + section, "duplicate"},
		{minimal + strings.Repeat(section, 5), "at most 4"},
		{replaced(`"internet"`, `"wan"`), "path"},
		{replaced("https:", "http:"), "target"},
		{replaced("https://files", "https://u:hunter2@files"), "target"},
		{replaced("files.test/a", "files.test/a?key=hunter2"), "target"},
		{replaced("files.test", "127.0.0.1"), "target"},
		{replaced("files.test", "100.64.0.9"), "Tailscale"},
		{replaced(`"internet"`, `"lan"`) + "[[throughput]]\nname = \"b\"\npath = \"lan\"\ntarget = \"https://10.0.0.1/\"\n", "any declared segment"},
		{synchronized + section, "ingestion"},
		{synchronized + strings.Replace(section, "files.test", "FILES.test.:443", 1), "ingestion"},
		{minimal + section + "interface = \"lo\"\n", "interface"},
		{minimal + section + "every = \"59m\"\n", "every"},
		{minimal + section + "every = \"169h\"\n", "every"},
		{minimal + section + "max_megabytes = -1\n", "max_megabytes"},
		{minimal + section + "max_megabytes = 1001\n", "max_megabytes"},
		{minimal + section + "max_duration = \"999ms\"\n", "max_duration"},
		{minimal + section + "max_duration = \"61s\"\n", "max_duration"},
		{minimal + section + "token = \"hunter2\"\n", "throughput.token"},
	} {
		if _, err := Parse([]byte(tt.document)); err == nil || !strings.Contains(err.Error(), tt.want) || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%s: %v, want %s", tt.document, err, tt.want)
		}
	}
}

func TestLinkDefaults(t *testing.T) {
	cfg, err := Load("../../examples/links.toml")
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range [][2]time.Duration{{30 * time.Second, 2 * time.Second}, {time.Minute, 3 * time.Second}, {time.Minute, 10 * time.Second}} {
		if l := cfg.Links[i]; l.Every.Duration != want[0] || l.Timeout.Duration != want[1] {
			t.Errorf("%s: every %v, timeout %v", l.Name, l.Every, l.Timeout)
		}
	}
}

func TestLoad(t *testing.T) {
	for _, name := range []string{"box-only", "verification", "links", "throughput"} {
		if _, err := Load("../../examples/" + name + ".toml"); err != nil {
			t.Errorf("example %s rejected: %v", name, err)
		}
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
	if _, err := Load(big); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Errorf("oversized file: err = %v", err)
	}
}
