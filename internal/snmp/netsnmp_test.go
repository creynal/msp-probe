package snmp

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/creynal/msp-probe/internal/health"
)

// TestNetSNMP reads a real agent, started on the loopback interface only.
// PROBE_LAB_SNMPD is the path of the snmpd program of Net-SNMP.
func TestNetSNMP(t *testing.T) {
	program := os.Getenv("PROBE_LAB_SNMPD")
	if program == "" {
		t.Skip("PROBE_LAB_SNMPD is not set")
	}
	dir := t.TempDir()
	free, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := netip.MustParseAddrPort(free.LocalAddr().String())
	free.Close()
	file := func(name, text string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	conf := file("snmpd.conf", `sysName synthetic-host
createUser sha256 SHA-256 "synthetic-auth" AES "synthetic-priv"
createUser sha SHA "synthetic-auth" AES "synthetic-priv"
createUser sha512 SHA-512 "synthetic-auth" AES-256 "synthetic-priv"
createUser narrow SHA-256 "synthetic-auth" AES "synthetic-priv"
view all included .1
view little included .1.3.6.1.2.1.31
rouser sha256 authpriv -V all
rouser sha authpriv -V all
rouser sha512 authpriv -V all
rouser narrow authpriv -V little
rocommunity synthetic-community 127.0.0.1
`)
	cmd := exec.CommandContext(t.Context(), program, "-f", "-Lf", filepath.Join(dir, "log"), "-C", "-c", conf, "-I", "-smux", fmt.Sprintf("udp:%s", address))
	cmd.Env = append(os.Environ(), "SNMP_PERSISTENT_DIR="+dir, "MIBS=")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	time.Sleep(2 * time.Second)

	auth, priv, wrong := file("auth", "synthetic-auth"), file("priv", "synthetic-priv"), file("wrong", "not-the-password")
	v3 := Target{Name: "lab", Address: address, Version: "3", User: "sha256", AuthProtocol: "sha256", AuthFile: auth, PrivProtocol: "aes", PrivFile: priv}
	good := map[string]Target{"sha256": v3, "2c": {Name: "lab", Address: address, Version: Version2c, CommunityFile: file("community", "synthetic-community")}}
	x := v3
	x.User, x.AuthProtocol = "sha", "sha"
	good["sha"] = x
	x.User, x.AuthProtocol, x.PrivProtocol = "sha512", "sha512", "aes256"
	good["sha512 aes256"] = x
	for name, target := range good {
		r, f := fetch(t, target)
		if r == nil || r.name != "synthetic-host" || !strings.HasPrefix(r.object, ".1.3.6.1.4.1.8072.") || len(r.ports) == 0 || r.uptime == 0 {
			t.Errorf("%s: %+v, %+v", name, f, r)
			continue
		}
		wide := 0
		for _, p := range r.ports {
			if p.wide {
				wide++
			}
		}
		t.Logf("%s: %d interfaces, %d with 64-bit counters, missing %v, %q", name, len(r.ports), wide, r.missing, f.text)
	}

	bad := map[string]func(x *Target){
		"password": func(x *Target) { x.AuthFile = wrong }, "encryption": func(x *Target) { x.PrivFile = wrong },
		"user": func(x *Target) { x.User = "nobody" }, "protocol": func(x *Target) { x.AuthProtocol = "sha" },
		"view": func(x *Target) { x.User = "narrow" },
	}
	for name, change := range bad {
		x := v3
		change(&x)
		r, f := fetch(t, x)
		t.Logf("%s: %+v", name, f)
		if r != nil || f.state == health.Healthy || f.state == "" {
			t.Errorf("%s: accepted", name)
		}
		if (name == "password" || name == "user" || name == "protocol") && !f.final {
			t.Errorf("%s: would be tried again", name)
		}
	}
}
