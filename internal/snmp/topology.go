package snmp

import (
	"cmp"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/creynal/msp-probe/internal/inventory"
)

const (
	// A port with more addresses leads to another switch or to an access
	// point. A telephone, its computer and a virtual machine make three.
	maxOnAccessPort = 3
	maxAddresses    = 8 // of one neighbor
)

// surroundings is what the tables are compared with.
type surroundings struct {
	target   string
	ports    []port
	own      map[string]bool   // addresses of the device itself and of the probe
	switches map[string]bool   // addresses of the other managed switches
	segments map[string]string // where private addresses were seen on the LAN
	excluded func(ip netip.Addr) bool
}

type found struct {
	addresses []netip.Addr
	vlans     map[int]bool
	port      int
	direct    *adjacent
	hidden    bool
}

// describe turns the tables into mentions of devices. None of them proves a
// presence: an entry outlives the device.
func (t *tables) describe(at time.Time, s surroundings) []inventory.Observation {
	devices := make(map[string]*found)
	get := func(mac string) *found {
		d := devices[mac]
		if d == nil {
			d = &found{vlans: make(map[int]bool)}
			devices[mac] = d
		}
		return d
	}
	relays := maps.Clone(s.switches)
	if relays == nil {
		relays = make(map[string]bool)
	}
	uplinks := map[int]bool{0: true} // an unknown port says nothing
	for i, a := range t.adjacent {
		if (a.has("bridge") || a.has("wlan")) && !a.has("telephone") {
			uplinks[a.port] = true
			relays[a.mac] = true
		}
		if a.mac != "" {
			get(a.mac).direct = &t.adjacent[i]
		}
	}
	behind := make(map[int]map[string]bool)
	for _, l := range t.learned {
		if s.own[l.mac] {
			continue
		}
		if behind[l.port] == nil {
			behind[l.port] = make(map[string]bool)
		}
		behind[l.port][l.mac] = true
		if relays[l.mac] {
			uplinks[l.port] = true
		}
	}
	for port, macs := range behind {
		if len(macs) > maxOnAccessPort {
			uplinks[port] = true
		}
	}
	for _, l := range t.learned {
		d := get(l.mac)
		if !t.forwarding {
			continue // known, but not where
		}
		if l.vlan != 0 {
			d.vlans[l.vlan] = true
		}
		if !uplinks[l.port] {
			d.port = l.port
		}
	}
	for _, n := range t.neighbors {
		if !inventory.AssignableIP(n.ip) {
			continue
		}
		d := get(n.mac)
		d.hidden = d.hidden || s.excluded(n.ip)
		if !slices.Contains(d.addresses, n.ip) {
			d.addresses = append(d.addresses, n.ip)
		}
	}

	names := make(map[int]string)
	for _, p := range s.ports {
		names[p.index] = cmp.Or(p.name, strconv.Itoa(p.index))
	}
	var list []inventory.Observation
	for _, mac := range slices.Sorted(maps.Keys(devices)) {
		d := devices[mac]
		segment := s.segments[mac]
		// A private address means nothing outside a segment.
		if d.hidden || s.own[mac] || !usable(mac) || !global(mac) && segment == "" {
			continue
		}
		o := inventory.Observation{Source: inventory.SourceSNMPTables, Kind: inventory.Documentary, ObservedAt: at.UTC(), Segment: segment, MAC: mac}
		add := func(name, value string, c inventory.Confidence, rule string) {
			if inventory.ValidText(value) {
				o.Attributes = append(o.Attributes, inventory.Attribute{Name: name, Value: value, Confidence: c, Rule: rule})
			}
		}
		// More addresses belong to a router that answers for others.
		if n := len(d.addresses); n > 0 && n <= maxAddresses {
			slices.SortFunc(d.addresses, netip.Addr.Compare)
			var texts []string
			for _, ip := range d.addresses {
				texts = append(texts, ip.String())
			}
			add(inventory.AttrNeighborIPs, strings.Join(texts, ","), inventory.Medium, "snmp-neighbors")
		}
		if len(d.vlans) == 1 {
			for vlan := range d.vlans {
				add(inventory.AttrVLAN, strconv.Itoa(vlan), inventory.Medium, "snmp-forwarding")
			}
		}
		rule, port := "snmp-forwarding", d.port
		if a := d.direct; a != nil {
			// Low: what the device says by itself comes first.
			add(inventory.AttrName, a.name, inventory.Low, "snmp-lldp")
			add(inventory.AttrLLDPDescription, a.description, inventory.Low, "snmp-lldp")
			add(inventory.AttrLLDPCapabilities, strings.Join(a.capabilities, ","), inventory.Low, "snmp-lldp")
			if a.port != 0 {
				rule, port = "snmp-lldp", a.port
			}
		}
		if names[port] != "" {
			add(inventory.AttrSwitchPort, s.target+" "+names[port], inventory.Medium, rule)
		}
		list = append(list, o)
	}
	return list
}
