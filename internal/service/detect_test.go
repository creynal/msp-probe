package service

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func TestDefaultInterface(t *testing.T) {
	const header = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"
	const (
		wired  = "enp3s0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n"
		wifi   = "wlan0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n"
		second = "enp4s0\t00000000\t0102A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n"
		tunnel = "tun0\t00000000\t00000000\t0001\t0\t0\t50\t00000000\t0\t0\t0\n"
		half   = "tun0\t00000000\t00000000\t0001\t0\t0\t0\t00000080\t0\t0\t0\n"
		lan    = "eth9\t0001A8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n"
		reject = "lo\t00000000\t00000000\t0200\t0\t0\t1\t00000000\t0\t0\t0\n"
	)
	ethernet := func(name string) bool { return name != "tun0" && name != "lo" }
	for _, tt := range []struct{ routes, want string }{
		{"", ""},
		{header, ""},
		{header + lan, ""},
		{header + lan + wifi + wired, "enp3s0"},
		{header + wired + second, ""}, // ambiguous
		{header + wired + wired, "enp3s0"},
		{header + wired + tunnel, ""}, // everything goes into a VPN: let a person choose
		{header + wired + half + reject, "enp3s0"},
		{header + "truncated\t00000000\n" + wired, "enp3s0"},
	} {
		if got := defaultInterface(strings.NewReader(tt.routes), ethernet); got != tt.want {
			t.Errorf("%q: %q, want %q", tt.routes, got, tt.want)
		}
	}
}

func TestSegments(t *testing.T) {
	addresses := func(name string) (list []netip.Prefix) {
		for _, a := range strings.Fields(map[string]string{
			"eth0":  "192.168.1.40/24 fe80::1/64 2001:db8::1/64 fd00::1/64",
			"wlan0": "192.168.1.41/24",
			"eth1":  "100.64.0.3/10 8.8.8.8/24 10.0.0.1/8 192.168.3.4/32",
			"eth2":  "192.168.0.1/16",
		}[name]) {
			list = append(list, netip.MustParsePrefix(a))
		}
		return list
	}
	for _, tt := range []struct{ names, want string }{
		{"eth0", "192.168.1.0/24"},
		{"eth0 wlan0", "192.168.1.0/24"},
		{"eth1", ""},
		{"eth0 eth2", "192.168.0.0/16"},
		{"missing", ""},
	} {
		if got := segments(strings.Fields(tt.names), addresses); !slices.Equal(got, strings.Fields(tt.want)) {
			t.Errorf("%s: %q, want %q", tt.names, got, tt.want)
		}
	}
}
