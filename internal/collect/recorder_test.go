package collect

import (
	"net/netip"
	"testing"
	"time"

	"github.com/creynal/msp-probe/internal/inventory"
)

func TestFactKey(t *testing.T) {
	base := func() inventory.Observation {
		return inventory.Observation{Source: "arp", Kind: inventory.Presence, ObservedAt: time.Unix(1, 0), Segment: "eth0",
			MAC: "00:11:22:00:00:01", IPs: []netip.Addr{netip.MustParseAddr("192.168.1.1")}}
	}
	later := base()
	later.ObservedAt = time.Unix(2, 0)
	if factKey(base()) != factKey(later) {
		t.Error("the date is part of the key")
	}
	seen := map[string]int{factKey(base()): -1}
	for i, change := range []func(o *inventory.Observation){
		func(o *inventory.Observation) { o.Source = "ndp" },
		func(o *inventory.Observation) { o.Kind++ },
		func(o *inventory.Observation) { o.Segment = "eth1" },
		func(o *inventory.Observation) { o.MAC = "00:11:22:00:00:02" },
		func(o *inventory.Observation) { o.IPs = nil },
		func(o *inventory.Observation) { o.IPs[0] = netip.MustParseAddr("192.168.1.2") },
		func(o *inventory.Observation) { o.IPs = append(o.IPs, netip.MustParseAddr("fe80::1")) },
		func(o *inventory.Observation) { o.Attributes = []inventory.Attribute{{Name: "name", Value: "a"}} },
		func(o *inventory.Observation) { o.Attributes = []inventory.Attribute{{Name: "name", Value: "b"}} },
		func(o *inventory.Observation) { o.Services = []inventory.Service{{Type: "_ipp._tcp"}} },
		func(o *inventory.Observation) { o.ExternalIDs = []inventory.ExternalID{{Kind: "k", Value: "v"}} },
		func(o *inventory.Observation) { o.Source, o.Segment = `arp" "x`, "" },
	} {
		o := base()
		change(&o)
		if previous, ok := seen[factKey(o)]; ok {
			t.Errorf("change %d has the key of %d", i, previous)
		}
		seen[factKey(o)] = i
	}
}

func BenchmarkFactKey(b *testing.B) {
	o := inventory.Observation{Source: "arp", Kind: inventory.Presence, Segment: "eth0", MAC: "00:11:22:00:00:01", IPs: []netip.Addr{netip.MustParseAddr("192.168.1.1")}}
	for b.Loop() {
		factKey(o)
	}
}
