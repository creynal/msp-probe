// Package decode turns captured Ethernet frames into inventory observations.
// It is portable, keeps no state and treats every byte as untrusted.
package decode

import (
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
	protocolUDP   = 17
)

var errTruncated = errors.New("trame tronquée")

// packet carries what every decoder needs to build observations.
type packet struct {
	at      time.Time
	segment string
	source  net.HardwareAddr // Ethernet sender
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
	payload := frame[14:]
	// 802.1Q frames belong to another segment: a VLAN is observed through
	// its own interface, prepared by the administrator.
	switch binary.BigEndian.Uint16(frame[12:]) {
	case etherTypeARP:
		return p.arp(payload)
	case etherTypeIPv4:
		return p.ipv4(payload)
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
	src := netip.AddrFrom4([4]byte(b[12:16]))
	udp := b[header:total] // drops the Ethernet padding
	if len(udp) < 8 {
		return nil, errTruncated
	}
	length := int(binary.BigEndian.Uint16(udp[4:]))
	if length < 8 || length > len(udp) {
		return nil, fmt.Errorf("longueur UDP invalide %d", length)
	}
	srcPort, dstPort := binary.BigEndian.Uint16(udp), binary.BigEndian.Uint16(udp[2:])
	if srcPort == dhcpClientPort && dstPort == dhcpServerPort || srcPort == dhcpServerPort && dstPort == dhcpClientPort {
		return p.dhcp(src, dstPort == dhcpServerPort, udp[8:length])
	}
	return nil, nil
}
