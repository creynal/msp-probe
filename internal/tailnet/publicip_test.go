package tailnet

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"tailscale.com/net/netcheck"

	"github.com/creynal/msp-probe/internal/health"
	"github.com/creynal/msp-probe/internal/outbox"
)

func TestPublicAddresses(t *testing.T) {
	const v4, v6 = "203.0.113.7", "2001:db8::7"
	for _, c := range []struct{ seen4, seen6, want4, want6 string }{
		{v4, v6, v4, v6},
		{v4, "", v4, ""},
		{"", v6, "", v6},
		{"::ffff:" + v4, "", v4, ""},
		{"192.168.1.10", "fd00::1", "", ""},
		{"127.0.0.1", "::1", "", ""},
		{"169.254.1.1", "fe80::1", "", ""},
		{"100.64.0.1", v6, "", v6}, // behind the operator, or a tailnet address
		{"0.0.0.0", "::", "", ""},
		{"", "", "", ""},
	} {
		var r netcheck.Report
		if c.seen4 != "" {
			r.GlobalV4 = netip.AddrPortFrom(netip.MustParseAddr(c.seen4), 41641)
		}
		if c.seen6 != "" {
			r.GlobalV6 = netip.AddrPortFrom(netip.MustParseAddr(c.seen6), 41641)
		}
		var want outbox.PublicIP
		if c.want4 != "" {
			want.V4 = netip.MustParseAddr(c.want4)
		}
		if c.want6 != "" {
			want.V6 = netip.MustParseAddr(c.want6)
		}
		got := publicAddresses(&r)
		if want == (outbox.PublicIP{}) {
			if got != nil {
				t.Errorf("%+v: got %v, want unknown", c, got)
			}
		} else if got == nil || *got != want {
			t.Errorf("%+v: got %v", c, got)
		}
	}
	if publicAddresses(nil) != nil {
		t.Error("an address without a report")
	}
}

// TestPublicIP asks the relay again each time.
func TestPublicIP(t *testing.T) {
	control := startControl(t)
	dir := t.TempDir()
	p := newTransport(t, control, dir)
	_, err := p.PublicIP(t.Context())
	wantFailure(t, err, health.Denied, health.CauseNotEnrolled, "not enrolled")
	if n := control.NumRegisterRequests(); n != 0 {
		t.Errorf("%d registrations without a key", n)
	}

	putKey(t, dir, testKey, 0o600)
	if ip, err := p.PublicIP(t.Context()); err != nil || ip != nil { // the relay sees the loopback
		t.Fatalf("PublicIP = %v, %v", ip, err)
	}
	first := p.netcheck(t.Context())
	second := p.netcheck(t.Context())
	if first == nil || second == nil || first == second {
		t.Fatalf("reports %p then %p, want two new ones", first, second)
	}
	for _, r := range []*netcheck.Report{first, second} {
		if r.GlobalV4.Addr() != netip.MustParseAddr("127.0.0.1") {
			t.Errorf("address seen by the relay = %v", r.GlobalV4)
		}
	}
}

// TestPublicIPSilent is a site that blocks UDP.
func TestPublicIPSilent(t *testing.T) {
	control := startControl(t)
	silent, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	control.DERPMap.Regions[1].Nodes[0].STUNPort = silent.LocalAddr().(*net.UDPAddr).Port
	dir := t.TempDir()
	putKey(t, dir, testKey, 0o600)
	p := newTransport(t, control, dir)
	if err := p.Enroll(t.Context()); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	ip, err := p.PublicIP(t.Context())
	if err != nil || ip != nil {
		t.Errorf("PublicIP = %v, %v, want unknown", ip, err)
	}
	if d := time.Since(start); d > publicIPFor+2*time.Second {
		t.Errorf("answer after %s", d)
	}
}
