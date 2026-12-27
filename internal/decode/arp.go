package decode

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"

	"github.com/creynal/msp-probe/internal/inventory"
)

// arp only trusts the sender about itself. The target of a message is a
// question or a recipient, not a sighting.
func (p packet) arp(b []byte) ([]inventory.Observation, error) {
	if len(b) < 28 {
		return nil, errTruncated
	}
	if binary.BigEndian.Uint16(b) != 1 || binary.BigEndian.Uint16(b[2:]) != etherTypeIPv4 || b[4] != 6 || b[5] != 4 {
		return nil, errors.New("ARP : formats d'adresses inattendus")
	}
	if operation := binary.BigEndian.Uint16(b[6:]); operation != 1 && operation != 2 {
		return nil, nil
	}
	sender := net.HardwareAddr(b[8:14])
	if !bytes.Equal(sender, p.source) {
		return nil, errors.New("ARP : émetteur différent de celui de la trame")
	}
	o := p.presence("arp", sender)
	// 0.0.0.0 is a probe: the address is being tested, not used.
	if ip := netip.AddrFrom4([4]byte(b[14:18])); !ip.IsUnspecified() {
		o.IPs = []netip.Addr{ip}
	}
	return []inventory.Observation{o}, nil
}
