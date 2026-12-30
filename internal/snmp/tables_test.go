package snmp

import (
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"github.com/gosnmp/gosnmp"

	"github.com/creynal/msp-probe/internal/health"
)

const (
	phone  = "00:11:22:00:00:01"
	laptop = "00:11:22:00:00:02"
	far    = "00:11:22:00:00:03"
)

// dotted writes an address as an index.
func dotted(mac string) string {
	var b [6]int
	fmt.Sscanf(mac, "%x:%x:%x:%x:%x:%x", &b[0], &b[1], &b[2], &b[3], &b[4], &b[5])
	return strings.Trim(strings.ReplaceAll(fmt.Sprint(b), " ", "."), "[]")
}

func raw(mac string) string {
	var b [6]byte
	fmt.Sscanf(mac, "%x:%x:%x:%x:%x:%x", &b[0], &b[1], &b[2], &b[3], &b[4], &b[5])
	return string(b[:])
}

// surround gives the switch neighbors. Bridge port n is interface 100+n.
func (a *agent) surround() {
	for n := 1; n <= 4; n++ {
		a.set(fmt.Sprintf("%s.%d", oidBridgePorts, n), gosnmp.Integer, 100+n)
	}
	// Database 1 is VLAN 10; database 2 serves VLANs 20 and 30.
	a.set(oidVLANs+".0.10", gosnmp.Gauge32, uint32(1))
	a.set(oidVLANs+".7.10", gosnmp.Gauge32, uint32(1))
	a.set(oidVLANs+".0.20", gosnmp.Gauge32, uint32(2))
	a.set(oidVLANs+".0.30", gosnmp.Gauge32, uint32(2))
	a.set(oidForwardingVLAN+".1."+dotted(phone), gosnmp.Integer, 1)
	a.set(oidForwardingVLAN+".2."+dotted(laptop), gosnmp.Integer, 2)
	a.set(oidForwardingVLAN+".3."+dotted(far), gosnmp.Integer, 9)   // unknown port, unknown database
	a.set(oidForwardingVLAN+".1."+dotted(other), gosnmp.Integer, 0) // not learned
	a.set(oidForwarding+"."+dotted(card1), gosnmp.Integer, 3)       // only read without the other one
	a.set(oidNeighbors+".5.192.168.1.20", gosnmp.OctetString, raw(phone))
	a.set(oidNeighbors+".5.192.168.1.21", gosnmp.OctetString, "") // incomplete entry
	a.set(oidLLDPLocal+"2.1", gosnmp.Integer, portIsName)
	a.set(oidLLDPLocal+"3.1", gosnmp.OctetString, "Gi0/3")
	a.set(oidLLDPLocal+"2.2", gosnmp.Integer, portIsMAC)
	a.set(oidLLDPLocal+"3.2", gosnmp.OctetString, "\x00\x1b\x54\x00\x00\x04")
	a.set(oidLLDPLocal+"2.3", gosnmp.Integer, portIsLocal)
	a.set(oidLLDPLocal+"3.3", gosnmp.OctetString, "2")
	a.set(oidLLDPLocal+"2.4", gosnmp.Integer, 1)
	a.set(oidLLDPLocal+"3.4", gosnmp.OctetString, "Gi0/2") // an alias, whatever it looks like
	for n, mac := range []string{phone, laptop, far, other} {
		row := fmt.Sprintf(".0.%d.1", n+1)
		a.set(oidLLDPRemote+"4"+row, gosnmp.Integer, chassisIsMAC)
		a.set(oidLLDPRemote+"5"+row, gosnmp.OctetString, raw(mac))
		a.set(oidLLDPRemote+"9"+row, gosnmp.OctetString, fmt.Sprintf("voisin-%d", n+1))
	}
	a.set(oidLLDPRemote+"10.0.1.1", gosnmp.OctetString, "Synthetic\r\nPhone")
	a.set(oidLLDPRemote+"12.0.1.1", gosnmp.OctetString, "\x14") // wlan, telephone
	a.set(oidLLDPLocal+"2.9", gosnmp.Integer, portIsName)
	a.set(oidLLDPLocal+"3.9", gosnmp.OctetString, "") // must not match a port without a name
	a.set(oidLLDPRemote+"4.0.9.1", gosnmp.Integer, 7) // named by itself, not by an address
	a.set(oidLLDPRemote+"5.0.9.1", gosnmp.OctetString, "sixsix")
}

func fetchTables(t *testing.T, target Target, ports []port) (*tables, failure) {
	t.Helper()
	secrets, err := target.load()
	if err != nil {
		t.Fatal(err)
	}
	r, err := target.readTables(t.Context(), secrets, ports)
	f, ok := errors.AsType[failure](err)
	if err != nil && !ok {
		t.Fatalf("unexpected error %#v", err)
	}
	return r, f
}

func TestTables(t *testing.T) {
	want := &tables{
		forwarding: true,
		neighbors:  []neighbor{{netip.MustParseAddr("192.168.1.20"), phone}},
		learned:    []learned{{phone, 101, 10}, {laptop, 102, 0}, {far, 0, 0}},
		adjacent: []adjacent{
			{port: 3, mac: phone, name: "voisin-1", description: "Synthetic Phone", capabilities: []string{"wlan", "telephone"}},
			{port: 4, mac: laptop, name: "voisin-2"},
			{port: 2, mac: far, name: "voisin-3"},
			{port: 104, mac: other, name: "voisin-4"},
			{},
		},
	}
	for _, version := range []string{"3", Version2c} {
		t.Run(version, func(t *testing.T) {
			t.Parallel()
			a := newAgent(t)
			a.fill(4)
			a.surround()
			target := a.target(version)
			r, _ := fetch(t, target)
			r.ports = append(r.ports, port{index: 77})
			for _, binds := range []int{0, 3} { // short answers must not lose anything
				a.shorten(binds)
				got, f := fetchTables(t, target, r.ports)
				if f.text != "" || !reflect.DeepEqual(got, want) {
					t.Errorf("%+v\n got %+v\nwant %+v", f, got, want)
				}
			}
			a.onlyReads()
		})
	}
}

func TestIncompleteTables(t *testing.T) {
	t.Parallel()
	a := newAgent(t)
	a.fill(4)
	a.surround()
	target := a.target(Version2c)

	a.remove(oidForwardingVLAN)
	got, f := fetchTables(t, target, nil)
	if f.text != "" || !reflect.DeepEqual(got.learned, []learned{{card1, 103, 0}}) {
		t.Errorf("without VLAN: %+v, %+v", f, got)
	}

	// An error in one table does not hide the others, but the ports are then
	// left out: an uplink may be among what is missing.
	refuse := func(column string) {
		a.alter(func(p *gosnmp.SnmpPacket) *gosnmp.SnmpPacket {
			if len(p.Variables) > 0 && strings.HasPrefix(p.Variables[0].Name, column+".") {
				p.Error, p.Variables = gosnmp.GenErr, nil
			}
			return p
		})
	}
	for column, name := range map[string]string{oidForwarding: "MAC addresses by port", oidLLDPRemote + "4": "LLDP"} {
		refuse(column)
		got, f = fetchTables(t, target, nil)
		if f.state != health.Partial || f.final || !strings.Contains(f.text, name) || got.forwarding || len(got.neighbors) != 1 {
			t.Errorf("%s: %+v, %+v", name, f, got)
		}
	}
	refuse(oidNeighbors)
	if got, f = fetchTables(t, target, nil); !strings.Contains(f.text, "(IP neighbors)") || !got.forwarding || len(got.neighbors) != 0 {
		t.Errorf("neighbors: %+v, %+v", f, got)
	}

	// A faulty agent that repeats the same rows for ever.
	a.alter(func(p *gosnmp.SnmpPacket) *gosnmp.SnmpPacket {
		for i := range p.Variables {
			p.Variables[i] = gosnmp.SnmpPDU{Name: oidNeighbors + ".5.192.168.1.20", Type: gosnmp.OctetString, Value: raw(phone)}
		}
		return p
	})
	if got, f = fetchTables(t, target, nil); f.text != "" || len(got.neighbors) != 1 {
		t.Errorf("loop: %+v, %+v", f, got)
	}

	a.alter(nil)
	for _, prefix := range []string{".1.3.6.1.2.1.17.", ".1.0.8802.", oidNeighbors} {
		a.remove(prefix)
	}
	if got, f = fetchTables(t, target, nil); got == nil || f.state != health.Partial || !strings.Contains(f.text, "none is available") {
		t.Errorf("no table: %+v, %+v", f, got)
	}
}

func TestLongTable(t *testing.T) {
	t.Parallel()
	a := newAgent(t)
	a.surround()
	a.remove(oidForwardingVLAN)
	for i := range maxEntries + 1 {
		a.set(fmt.Sprintf("%s.0.17.34.1.%d.%d", oidForwarding, i>>8, i&255), gosnmp.Integer, 1)
	}
	got, f := fetchTables(t, a.target(Version2c), nil)
	if f.code != health.CauseLimit || got.forwarding || len(got.learned) != maxEntries || len(got.neighbors) != 1 {
		t.Errorf("%+v, %d addresses, %d neighbors", f, len(got.learned), len(got.neighbors))
	}
	a.remove(oidForwarding)
	for i := range maxEntries {
		a.set(fmt.Sprintf("%s.%d", oidBridgePorts, i+1), gosnmp.Integer, i+1)
	}
	if got, f = fetchTables(t, a.target(Version2c), nil); f.code != health.CauseLimit || got.forwarding {
		t.Errorf("too many ports: %+v", f)
	}
	a.remove(oidBridgePorts)
	for i := range maxEntries + 1 {
		a.set(fmt.Sprintf("%s.5.10.0.%d.%d", oidNeighbors, i>>8, i&255), gosnmp.OctetString, raw(phone))
	}
	if got, f = fetchTables(t, a.target(Version2c), nil); f.code != health.CauseLimit || !strings.Contains(f.text, "(IP neighbors)") || len(got.neighbors) != maxEntries {
		t.Errorf("%+v, %d neighbors", f, len(got.neighbors))
	}
}
