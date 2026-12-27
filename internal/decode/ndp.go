package decode

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"

	"github.com/creynal/msp-probe/internal/inventory"
)

// ICMPv6 types of the Neighbor Discovery Protocol (RFC 4861).
const (
	ndpRouterSolicitation    = 133
	ndpRouterAdvertisement   = 134
	ndpNeighborSolicitation  = 135
	ndpNeighborAdvertisement = 136
)

// Options carrying the link-layer address of the source or the target.
const (
	ndpSourceLink = 1
	ndpTargetLink = 2
)

// ndp only trusts the sender about itself, like arp.
func (p packet) ndp(src netip.Addr, hopLimit byte, b []byte) ([]inventory.Observation, error) {
	if len(b) < 4 {
		return nil, errTruncated
	}
	var fixed int
	switch b[0] {
	case ndpRouterSolicitation:
		fixed = 8
	case ndpRouterAdvertisement:
		fixed = 16
	case ndpNeighborSolicitation, ndpNeighborAdvertisement:
		fixed = 24
	default:
		return nil, nil
	}
	if len(b) < fixed {
		return nil, errTruncated
	}
	// A lower limit means that a router forwarded a forged message.
	if hopLimit != 255 || b[1] != 0 {
		return nil, errors.New("NDP : message non local ou invalide")
	}
	links, err := ndpLinks(b[fixed:])
	if err != nil {
		return nil, err
	}
	for kind, link := range links {
		if len(link) < 6 || !bytes.Equal(link[:6], p.source) {
			return nil, fmt.Errorf("NDP : adresse de liaison (option %d) différente de l'émetteur", kind)
		}
	}

	o := p.presence("ndp", p.source)
	// "::" is used before the sender owns an address.
	if !src.IsUnspecified() {
		o.IPs = append(o.IPs, src)
	}
	switch b[0] {
	case ndpRouterAdvertisement:
		// A zero lifetime means "not a default router": a router going away
		// or, for instance, a Thread border router.
		if b[6] == 0 && b[7] == 0 {
			break
		}
		o.Attributes = []inventory.Attribute{{
			Name: inventory.AttrRole, Value: "ipv6_router", Confidence: inventory.Medium, Rule: "ndp-router-advertisement",
		}}
	case ndpNeighborAdvertisement:
		// The target belongs to the sender only if it says so explicitly.
		target := netip.AddrFrom16([16]byte(b[8:24]))
		if _, ok := links[ndpTargetLink]; ok && target != src {
			o.IPs = append(o.IPs, target)
		}
	}
	return []inventory.Observation{o}, nil
}

func ndpLinks(b []byte) (map[byte][]byte, error) {
	links := make(map[byte][]byte)
	for len(b) > 0 {
		if len(b) < 8 || b[1] == 0 || len(b) < int(b[1])*8 {
			return nil, errors.New("NDP : option invalide")
		}
		end := int(b[1]) * 8
		if b[0] == ndpSourceLink || b[0] == ndpTargetLink {
			links[b[0]] = b[2:end]
		}
		b = b[end:]
	}
	return links, nil
}
