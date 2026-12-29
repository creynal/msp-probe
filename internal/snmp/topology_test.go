package snmp

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/creynal/msp-probe/internal/inventory"
)

// told sums up what the tables say: address, then sorted attributes.
func told(t *testing.T, x tables, s surroundings) map[string]string {
	t.Helper()
	if s.excluded == nil {
		s.excluded = func(netip.Addr) bool { return false }
	}
	s.target = "sw"
	s.ports = []port{{index: 1, name: "Gi1"}, {index: 2, name: "Gi2"}, {index: 3}}
	out := make(map[string]string)
	for _, o := range x.describe(time.Now(), s) {
		if o.Kind != inventory.Documentary || o.Source != inventory.SourceSNMPTables || len(o.IPs)+len(o.ExternalIDs) > 0 {
			t.Errorf("not a mere mention: %+v", o)
		}
		var parts []string
		for _, a := range o.Attributes {
			parts = append(parts, a.Name+"="+a.Value)
		}
		out[o.MAC+"@"+o.Segment] = strings.Join(parts, " ")
	}
	return out
}

func TestTopology(t *testing.T) {
	many := func(port int) (list []learned) {
		for i := range maxOnAccessPort + 1 {
			list = append(list, learned{fmt.Sprintf("00:11:22:00:01:%02x", i), port, 0})
		}
		return list
	}
	const private = "02:00:00:00:00:07"
	ip := func(text string) netip.Addr { return netip.MustParseAddr(text) }
	bridge := []string{"bridge"}
	tests := []struct {
		name   string
		tables tables
		s      surroundings
		want   map[string]string
	}{
		{name: "access port", tables: tables{forwarding: true, learned: []learned{{phone, 1, 10}, {laptop, 1, 20}, {far, 3, 0}}},
			want: map[string]string{phone + "@": "vlan=10 switch_port=sw Gi1", laptop + "@": "vlan=20 switch_port=sw Gi1", far + "@": "switch_port=sw 3"}},
		{name: "known port, then unknown", tables: tables{forwarding: true, learned: []learned{{phone, 1, 10}, {phone, 0, 10}}},
			want: map[string]string{phone + "@": "vlan=10 switch_port=sw Gi1"}},
		{name: "LLDP without a port", tables: tables{forwarding: true, learned: []learned{{phone, 1, 0}}, adjacent: []adjacent{{mac: phone, name: "tel"}}},
			want: map[string]string{phone + "@": "name=tel switch_port=sw Gi1"}},
		{name: "in two VLANs", tables: tables{forwarding: true, learned: []learned{{phone, 1, 10}, {phone, 1, 20}}},
			want: map[string]string{phone + "@": "switch_port=sw Gi1"}},
		{name: "table cut short", tables: tables{learned: []learned{{phone, 1, 10}}}, want: map[string]string{phone + "@": ""}},
		{name: "unknown port", tables: tables{forwarding: true, learned: []learned{{phone, 0, 10}}}, want: map[string]string{phone + "@": "vlan=10"}},
		{name: "uplink by LLDP", tables: tables{forwarding: true, learned: []learned{{phone, 1, 10}, {laptop, 2, 10}},
			adjacent: []adjacent{{port: 1, mac: far, name: "sw-2", capabilities: bridge}}},
			want: map[string]string{phone + "@": "vlan=10", laptop + "@": "vlan=10 switch_port=sw Gi2", far + "@": "name=sw-2 lldp_capabilities=bridge switch_port=sw Gi1"}},
		{name: "uplink by LLDP, port known by its address only", tables: tables{forwarding: true, learned: []learned{{phone, 1, 0}, {far, 1, 0}},
			adjacent: []adjacent{{mac: far, capabilities: bridge}}},
			want: map[string]string{phone + "@": "", far + "@": "lldp_capabilities=bridge"}},
		{name: "access point", tables: tables{forwarding: true, learned: []learned{{phone, 1, 0}}, adjacent: []adjacent{{port: 1, mac: far, capabilities: []string{"wlan"}}}},
			want: map[string]string{phone + "@": "", far + "@": "lldp_capabilities=wlan switch_port=sw Gi1"}},
		{name: "computer behind a telephone", tables: tables{forwarding: true, learned: []learned{{laptop, 1, 0}, {phone, 1, 0}},
			adjacent: []adjacent{{port: 1, mac: phone, capabilities: []string{"bridge", "telephone"}}}},
			want: map[string]string{laptop + "@": "switch_port=sw Gi1", phone + "@": "lldp_capabilities=bridge,telephone switch_port=sw Gi1"}},
		{name: "uplink to a managed switch", tables: tables{forwarding: true, learned: []learned{{phone, 1, 0}, {far, 1, 0}}},
			s: surroundings{switches: map[string]bool{far: true, base: false}}, want: map[string]string{phone + "@": "", far + "@": ""}},
		{name: "itself and the probe", tables: tables{forwarding: true, learned: []learned{{base, 1, 0}, {phone, 1, 0}}},
			s: surroundings{own: map[string]bool{base: true}}, want: map[string]string{phone + "@": "switch_port=sw Gi1"}},
		{name: "virtual, group and empty addresses", tables: tables{forwarding: true, learned: []learned{{"00:00:5e:00:01:01", 1, 0}, {"01:00:5e:00:00:01", 1, 0}},
			neighbors: []neighbor{{ip("192.168.1.1"), "00:00:00:00:00:00"}}}, want: map[string]string{}},
		{name: "private address", tables: tables{forwarding: true, learned: []learned{{private, 1, 0}}}, want: map[string]string{}},
		{name: "private address seen on the LAN", tables: tables{forwarding: true, learned: []learned{{private, 1, 0}}},
			s: surroundings{segments: map[string]string{private: "eth0"}}, want: map[string]string{private + "@eth0": "switch_port=sw Gi1"}},
		{name: "neighbors of a router", tables: tables{neighbors: []neighbor{{ip("192.168.1.21"), phone}, {ip("192.168.1.9"), phone}, {ip("192.168.1.9"), phone}, {ip("224.0.0.1"), laptop}}},
			want: map[string]string{phone + "@": "neighbor_addresses=192.168.1.9,192.168.1.21"}},
		{name: "excluded", tables: tables{forwarding: true, learned: []learned{{phone, 1, 0}}, neighbors: []neighbor{{ip("192.168.1.9"), phone}, {ip("192.168.1.10"), phone}}},
			s: surroundings{excluded: func(a netip.Addr) bool { return a == ip("192.168.1.9") }}, want: map[string]string{}},
	}
	for _, test := range tests {
		if got := told(t, test.tables, test.s); fmt.Sprint(got) != fmt.Sprint(test.want) {
			t.Errorf("%s:\n got %q\nwant %q", test.name, got, test.want)
		}
	}
	if got := told(t, tables{forwarding: true, learned: many(1)}, surroundings{}); len(got) != maxOnAccessPort+1 || strings.Contains(fmt.Sprint(got), "switch_port") {
		t.Errorf("crowded port: %q", got)
	}
	if got := told(t, tables{forwarding: true, learned: many(1)[1:]}, surroundings{}); strings.Count(fmt.Sprint(got), "switch_port") != maxOnAccessPort {
		t.Errorf("full access port: %q", got)
	}
	var proxy tables
	for i := range maxAddresses + 1 {
		proxy.neighbors = append(proxy.neighbors, neighbor{netip.AddrFrom4([4]byte{10, 0, 0, byte(i + 1)}), phone})
	}
	if got := told(t, proxy, surroundings{}); got[phone+"@"] != "" || len(got) != 1 {
		t.Errorf("router answering for others: %q", got)
	}
}
