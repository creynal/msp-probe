package snmp

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/gosnmp/gosnmp"

	"github.com/creynal/msp-probe/internal/health"
)

const (
	tablesWithin      = 2 * readWithin
	maxTableRequests  = 1500
	maxTableRead      = 16 << 20
	tableRepetitions  = 20
	maxEntries        = 5000 // by table
	oidBridgePorts    = ".1.3.6.1.2.1.17.1.4.1.2"
	oidForwarding     = ".1.3.6.1.2.1.17.4.3.1.2"
	oidForwardingVLAN = ".1.3.6.1.2.1.17.7.1.2.2.1.2"
	oidVLANs          = ".1.3.6.1.2.1.17.7.1.4.2.1.3"
	oidNeighbors      = ".1.3.6.1.2.1.4.22.1.2"
	oidLLDPLocal      = ".1.0.8802.1.1.2.1.3.7.1."
	oidLLDPRemote     = ".1.0.8802.1.1.2.1.4.1.1."
)

// tables are what a switch or a router knows of the other devices.
type tables struct {
	neighbors []neighbor
	learned   []learned
	adjacent  []adjacent
	// forwarding tells that learned is complete: a part of it would make an
	// uplink look like the port of a single device.
	forwarding bool
}

type neighbor struct {
	ip  netip.Addr
	mac string
}

// learned is an address seen by the switch behind one of its ports.
type learned struct {
	mac  string
	port int // index of the interface, or 0
	vlan int // or 0
}

// adjacent is a direct neighbor that announces itself through LLDP.
type adjacent struct {
	port         int // index of the interface, or 0
	mac          string
	name         string
	description  string
	capabilities []string
}

func (a adjacent) has(capability string) bool { return slices.Contains(a.capabilities, capability) }

// walk reads one column whose rows have any index.
func (s *session) walk(column string, add func(index []int, v gosnmp.SnmpPDU) bool) error {
	next := column
	var last []int
	for {
		p, err := s.GetBulk([]string{next}, 0, tableRepetitions)
		if err := s.check(p, err); err != nil {
			return err
		}
		for _, v := range p.Variables {
			suffix, ok := strings.CutPrefix(v.Name, column+".")
			index, valid := parseIndex(suffix)
			if !ok || absent(v) || !valid || slices.Compare(index, last) <= 0 { // a faulty agent could loop
				return nil
			}
			last, next = index, v.Name
			if !add(index, v) {
				return nil
			}
		}
		if len(p.Variables) == 0 {
			return nil
		}
	}
}

func parseIndex(text string) ([]int, bool) {
	var index []int
	for part := range strings.SplitSeq(text, ".") {
		n, err := strconv.Atoi(part)
		if err != nil {
			return nil, false
		}
		index = append(index, n)
	}
	return index, true
}

// bytesOf reads an address written as an index.
func bytesOf(index []int) []byte {
	b := make([]byte, len(index))
	for i, n := range index {
		if n < 0 || n > 255 {
			return nil
		}
		b[i] = byte(n)
	}
	return b
}

// readTables asks for each table on its own: one that is missing or cut
// short does not hide the others. ports are the interfaces read before.
func (t Target) readTables(ctx context.Context, c credentials, ports []port) (*tables, error) {
	ctx, cancel := context.WithTimeout(ctx, tablesWithin)
	defer cancel()
	s, err := t.open(ctx, c)
	if err != nil {
		return nil, err
	}
	defer s.Close()
	defer context.AfterFunc(ctx, func() { s.wire.Close() })()
	s.wire.requests, s.wire.left = maxTableRequests, maxTableRead

	r := new(tables)
	bridge := make(map[int]int) // interface of each port of the bridge
	bridgeErr := s.walk(oidBridgePorts, func(index []int, v gosnmp.SnmpPDU) bool {
		if n, ok := number(v); ok && len(index) == 1 && n < 1<<31 {
			bridge[index[0]] = int(n)
		}
		return len(bridge) < maxEntries
	})
	forwardingErr := full(len(bridge), bridgeErr)
	if forwardingErr == nil {
		forwardingErr = s.forwarding(r, bridge)
	}
	lldpErr := s.lldp(r, bridge, ports) // tells which ports lead to a switch
	r.forwarding = forwardingErr == nil && lldpErr == nil
	neighborsErr := s.walk(oidNeighbors, func(index []int, v gosnmp.SnmpPDU) bool {
		if mac := macAddress(v); mac != "" && len(index) == 5 {
			if ip, ok := netip.AddrFromSlice(bytesOf(index[1:])); ok {
				r.neighbors = append(r.neighbors, neighbor{ip, mac})
			}
		}
		return len(r.neighbors) < maxEntries
	})
	neighborsErr = full(len(r.neighbors), neighborsErr)
	var cut []string
	var cause failure
	for _, table := range []struct {
		name string
		err  error
	}{{"MAC addresses by port", forwardingErr}, {"LLDP", lldpErr}, {"IP neighbors", neighborsErr}} {
		if table.err != nil {
			cut = append(cut, table.name)
			if cause.text == "" {
				cause, _ = errors.AsType[failure](table.err)
			}
		}
	}
	switch {
	case len(cut) > 0:
		return r, failure{health.Partial, cause.code, "incomplete tables (" + strings.Join(cut, ", ") + "): " + cause.text, false}
	case len(r.learned)+len(r.adjacent)+len(r.neighbors) == 0:
		return r, failure{health.Partial, health.CauseEmpty, "tables requested, but none is available on this device", false}
	}
	return r, nil
}

var errTooLong = failure{health.Partial, health.CauseLimit, "table too long, the rest is ignored", false}

// full reports a table that was cut at the limit.
func full(n int, err error) error {
	if err == nil && n >= maxEntries {
		return errTooLong
	}
	return err
}

func (s *session) forwarding(r *tables, bridge map[int]int) error {
	// A filtering database may serve several VLANs: it then tells nothing.
	vlans := make(map[int]int)
	err := s.walk(oidVLANs, func(index []int, v gosnmp.SnmpPDU) bool {
		if n, ok := number(v); ok && len(index) == 2 && n < 1<<31 {
			if vlan, known := vlans[int(n)]; known && vlan != index[1] {
				vlans[int(n)] = 0
			} else {
				vlans[int(n)] = index[1]
			}
		}
		return len(vlans) < maxEntries
	})
	if err := full(len(vlans), err); err != nil {
		return err
	}
	long := false
	add := func(database int, mac []int, v gosnmp.SnmpPDU) bool {
		b, n := bytesOf(mac), uint64(0)
		if n, _ = number(v); b == nil || n == 0 || n >= 1<<31 { // no port: not learned
			return true
		}
		if long = len(r.learned) == maxEntries; long {
			return false
		}
		r.learned = append(r.learned, learned{net.HardwareAddr(b).String(), bridge[int(n)], vlans[database]})
		return true
	}
	err = s.walk(oidForwardingVLAN, func(index []int, v gosnmp.SnmpPDU) bool {
		return len(index) != 7 || add(index[0], index[1:], v)
	})
	if err == nil && len(r.learned) == 0 {
		err = s.walk(oidForwarding, func(index []int, v gosnmp.SnmpPDU) bool { return len(index) != 6 || add(-1, index, v) })
	}
	if err == nil && long {
		return errTooLong
	}
	return err
}

// Kinds of identifiers in the LLDP tables.
const (
	chassisIsMAC  = 4
	portIsMAC     = 3
	portIsName    = 5
	portIsLocal   = 7
	maxAdjacent   = 512
	capabilityMax = 8
)

var capabilityNames = [capabilityMax]string{"other", "repeater", "bridge", "wlan", "router", "telephone", "docsis", "station"}

func (s *session) lldp(r *tables, bridge map[int]int, ports []port) error {
	type row struct {
		adjacent
		number, kind int
		chassis      string
	}
	var order []string
	cut := false
	rows := make(map[string]*row)
	for _, column := range []int{4, 5, 9, 10, 12} {
		if err := s.walk(oidLLDPRemote+strconv.Itoa(column), func(index []int, v gosnmp.SnmpPDU) bool {
			if len(index) != 3 {
				return true
			}
			key := strconv.Itoa(index[1]) + "." + strconv.Itoa(index[2])
			n := rows[key]
			if n == nil {
				if cut = len(rows) == maxAdjacent; cut {
					return false
				}
				n = &row{number: index[1]}
				rows[key], order = n, append(order, key)
			}
			switch column {
			case 4:
				kind, _ := number(v)
				n.kind = int(min(kind, 255))
			case 5:
				n.chassis = macAddress(v)
			case 9:
				n.name = clean(octets(v))
			case 10:
				n.description = clean(octets(v))
			case 12:
				if b := octets(v); len(b) > 0 {
					for i, name := range capabilityNames {
						if b[0]>>(7-i)&1 != 0 {
							n.capabilities = append(n.capabilities, name)
						}
					}
				}
			}
			return true
		}); err != nil {
			return err
		}
		if cut {
			return errTooLong
		}
	}
	if len(rows) == 0 {
		return nil
	}
	kinds, places := make(map[int]int), make(map[int]int)
	if err := s.walk(oidLLDPLocal+"2", func(index []int, v gosnmp.SnmpPDU) bool {
		if kind, ok := number(v); ok && len(index) == 1 && kind < 256 {
			kinds[index[0]] = int(kind)
		}
		return len(kinds) < maxEntries
	}); err != nil {
		return err
	}
	if err := s.walk(oidLLDPLocal+"3", func(index []int, v gosnmp.SnmpPDU) bool {
		if len(index) != 1 {
			return true
		}
		for _, p := range ports {
			text := octets(v)
			switch kinds[index[0]] {
			case portIsName:
				if text != "" && text == p.name {
					places[index[0]] = p.index
				}
			case portIsMAC:
				if mac := macAddress(v); mac != "" && mac == p.mac {
					places[index[0]] = p.index
				}
			case portIsLocal:
				if text == strconv.Itoa(p.index) {
					places[index[0]] = p.index
				}
			}
		}
		return true
	}); err != nil {
		return err
	}
	for _, key := range order {
		n := rows[key]
		if n.port = places[n.number]; n.port == 0 {
			n.port = bridge[n.number] // the usual numbering of a switch
		}
		if n.kind == chassisIsMAC {
			n.mac = n.chassis
		}
		r.adjacent = append(r.adjacent, n.adjacent)
	}
	return nil
}
