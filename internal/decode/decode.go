// Package decode turns captured Ethernet frames into inventory observations.
// It is portable, keeps no state and treats every byte as untrusted.
package decode

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/creynal/msp-probe/internal/inventory"
)

const (
	etherTypeIPv4 = 0x0800
	etherTypeARP  = 0x0806
	etherTypeIPv6 = 0x86dd
	etherTypeLLDP = 0x88cc

	protocolUDP    = 17
	protocolICMPv6 = 58
)

var broadcastMAC = []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}

var errTruncated = errors.New("trame tronquée")

// packet carries what every decoder needs to build observations.
type packet struct {
	at      time.Time
	segment string
	source  net.HardwareAddr // Ethernet sender
	direct  bool             // broadcast that no router seems to have forwarded
}

// Frame decodes one Ethernet frame received on a segment. A frame of no
// interest gives no observation and no error; an error means a malformed or
// inconsistent frame, from which nothing is kept.
func Frame(frame []byte, at time.Time, segment string) ([]inventory.Observation, error) {
	list, err := decodeFrame(frame, at, segment)
	if err != nil {
		return nil, err
	}
	for _, o := range list {
		if err := o.Validate(); err != nil {
			return nil, err
		}
	}
	return list, nil
}

func decodeFrame(frame []byte, at time.Time, segment string) ([]inventory.Observation, error) {
	if len(frame) < 14 {
		return nil, errTruncated
	}
	p := packet{at: at, segment: segment, source: net.HardwareAddr(frame[6:12])}
	p.direct = bytes.Equal(frame[:6], broadcastMAC)
	payload := frame[14:]
	// 802.1Q frames belong to another segment: a VLAN is observed through
	// its own interface, prepared by the administrator.
	switch binary.BigEndian.Uint16(frame[12:]) {
	case etherTypeARP:
		return p.arp(payload)
	case etherTypeIPv4:
		return p.ipv4(payload)
	case etherTypeIPv6:
		return p.ipv6(payload)
	case etherTypeLLDP:
		return p.lldp(payload)
	}
	return nil, nil
}

func (p packet) presence(source string, mac net.HardwareAddr) inventory.Observation {
	return inventory.Observation{
		Source: source, Kind: inventory.Presence, ObservedAt: p.at, Segment: p.segment, MAC: mac.String(),
	}
}

func (p packet) ipv4(b []byte) ([]inventory.Observation, error) {
	if len(b) < 20 {
		return nil, errTruncated
	}
	header, total := int(b[0]&0x0f)*4, int(binary.BigEndian.Uint16(b[2:]))
	if b[0]>>4 != 4 || header < 20 || total < header {
		return nil, errors.New("en-tête IPv4 invalide")
	}
	// No supported protocol needs fragments.
	if b[9] != protocolUDP || binary.BigEndian.Uint16(b[6:])&0x3fff != 0 {
		return nil, nil
	}
	if len(b) < total {
		return nil, errTruncated
	}
	// Routers may relay NetBIOS broadcasts between segments, with a lower TTL.
	p.direct = p.direct && (b[8] == 32 || b[8] == 64 || b[8] == 128 || b[8] == 255)
	// Cutting at the total length drops the Ethernet padding.
	return p.udp(netip.AddrFrom4([4]byte(b[12:16])), netip.AddrFrom4([4]byte(b[16:20])), b[header:total])
}

func (p packet) ipv6(b []byte) ([]inventory.Observation, error) {
	if len(b) < 40 {
		return nil, errTruncated
	}
	if b[0]>>4 != 6 {
		return nil, errors.New("en-tête IPv6 invalide")
	}
	// No supported protocol uses extension headers.
	next := b[6]
	if next != protocolUDP && next != protocolICMPv6 {
		return nil, nil
	}
	end := 40 + int(binary.BigEndian.Uint16(b[4:]))
	if len(b) < end {
		return nil, errTruncated
	}
	src, dst := netip.AddrFrom16([16]byte(b[8:24])), netip.AddrFrom16([16]byte(b[24:40]))
	if next == protocolICMPv6 {
		return p.ndp(src, b[7], b[40:end])
	}
	return p.udp(src, dst, b[40:end])
}

func (p packet) udp(src, dst netip.Addr, b []byte) ([]inventory.Observation, error) {
	if len(b) < 8 {
		return nil, errTruncated
	}
	length := int(binary.BigEndian.Uint16(b[4:]))
	if length < 8 || length > len(b) {
		return nil, fmt.Errorf("longueur UDP invalide %d", length)
	}
	payload := b[8:length]
	srcPort, dstPort := binary.BigEndian.Uint16(b), binary.BigEndian.Uint16(b[2:])
	switch {
	case src.Is4() && srcPort == dhcpClientPort && dstPort == dhcpServerPort:
		return p.dhcp(src, true, payload)
	case src.Is4() && srcPort == dhcpServerPort && dstPort == dhcpClientPort:
		return p.dhcp(src, false, payload)
	// Multicast stays on the link. A unicast message may come from a router
	// on behalf of another segment.
	case dstPort == mdnsPort && (dst == mdnsGroup4 || dst == mdnsGroup6):
		return p.mdns(src, payload)
	case dstPort == llmnrPort && (dst == llmnrGroup4 || dst == llmnrGroup6):
		return p.llmnr(src, payload)
	case dstPort == ssdpPort && (dst == ssdpGroup4 || dst == ssdpGroup6):
		return p.ssdp(src, payload)
	case dstPort == netbiosNamePort && src.Is4() && p.direct:
		return p.netbiosName(src, payload)
	case dstPort == netbiosDataPort && src.Is4() && p.direct:
		return p.netbiosData(src, payload)
	}
	return nil, nil
}
