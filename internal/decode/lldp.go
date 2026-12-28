package decode

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/creynal/msp-probe/internal/inventory"
)

// LLDP element types.
const (
	lldpEnd          = 0
	lldpChassis      = 1
	lldpPort         = 2
	lldpTTL          = 3
	lldpName         = 5
	lldpDescription  = 6
	lldpCapabilities = 7
	lldpManagement   = 8
	lldpPrivate      = 127
)

const (
	chassisMAC = 4 // subtype of an identifier that is a MAC address

	// LLDP-MED inventory. Serial and asset numbers are left out.
	medOrganization = "\x00\x12\xbb"
	medManufacturer = 9
	medModel        = 10

	maxDescription = 200
)

var lldpCapabilityNames = []string{"other", "repeater", "bridge", "wlan", "router", "telephone", "docsis", "station"}

var errLLDP = errors.New("LLDP : message invalide")

// lldp describes the neighbor that sent the frame, or a further one behind
// an unmanaged switch that lets these frames through.
func (p packet) lldp(b []byte) ([]inventory.Observation, error) {
	o := p.presence("lldp", p.source)
	add := func(name, value, rule string) {
		if inventory.ValidText(value) {
			o.Attributes = append(o.Attributes, inventory.Attribute{Name: name, Value: value, Confidence: inventory.Medium, Rule: rule})
		}
	}
	seen := make(map[byte]bool)
	for i := 0; ; i++ {
		if len(b) == 0 && i > lldpTTL-1 {
			break // the end mark is often missing
		}
		if len(b) < 2 {
			return nil, errLLDP
		}
		header := binary.BigEndian.Uint16(b)
		kind, end := byte(header>>9), 2+int(header&0x1ff)
		if end > len(b) {
			return nil, errLLDP
		}
		value := b[2:end]
		b = b[end:]
		// The first three are mandatory and ordered.
		if i < lldpTTL && int(kind) != i+1 {
			return nil, errLLDP
		}
		if kind == lldpEnd {
			break
		}
		if kind <= lldpCapabilities {
			if seen[kind] {
				return nil, errLLDP
			}
			seen[kind] = true
		}
		switch kind {
		case lldpChassis:
			if len(value) < 2 {
				return nil, errLLDP
			}
			// Each port of a switch has its own address; the chassis has one.
			if value[0] == chassisMAC {
				if len(value) != 7 {
					return nil, errLLDP
				}
				o.MAC = net.HardwareAddr(value[1:]).String()
			}
		case lldpPort:
			if len(value) < 2 {
				return nil, errLLDP
			}
		case lldpTTL:
			if len(value) < 2 {
				return nil, errLLDP
			}
			if binary.BigEndian.Uint16(value) == 0 { // leaving
				return []inventory.Observation{o}, nil
			}
		case lldpName:
			add(inventory.AttrName, strings.TrimRight(string(value), "\x00"), "lldp-system-name")
		case lldpDescription:
			add(inventory.AttrLLDPDescription, singleLine(value), "lldp-description")
		case lldpCapabilities:
			if len(value) != 4 {
				return nil, errLLDP
			}
			var enabled []string
			for bit, name := range lldpCapabilityNames {
				if binary.BigEndian.Uint16(value[2:])>>bit&1 != 0 {
					enabled = append(enabled, name)
				}
			}
			add(inventory.AttrLLDPCapabilities, strings.Join(enabled, ","), "lldp-capabilities")
		case lldpManagement:
			if len(value) < 2 || 1+int(value[0]) > len(value) {
				return nil, errLLDP
			}
			// Declared, maybe on another network: not an address in use here.
			if ip, ok := netip.AddrFromSlice(value[2 : 1+max(1, int(value[0]))]); ok && (value[1] == 1 && ip.Is4() || value[1] == 2 && ip.Is6()) && inventory.AssignableIP(ip) {
				add(inventory.AttrManagementIP, ip.String(), "lldp-management-address")
			}
		case lldpPrivate:
			if len(value) < 4 {
				return nil, errLLDP
			}
			if string(value[:3]) != medOrganization {
				continue
			}
			switch text := strings.TrimRight(string(value[4:]), "\x00 "); value[3] {
			case medManufacturer:
				add(inventory.AttrVendor, text, "lldp-med-inventory")
			case medModel:
				add(inventory.AttrModel, text, "lldp-med-inventory")
			}
		}
	}
	return []inventory.Observation{o}, nil
}

// singleLine makes a free description fit in an attribute.
func singleLine(b []byte) string {
	if !utf8.Valid(b) {
		return ""
	}
	text := strings.Join(strings.FieldsFunc(string(b), func(r rune) bool { return unicode.IsControl(r) || r == ' ' }), " ")
	if len(text) <= maxDescription {
		return text
	}
	end := maxDescription
	for !utf8.RuneStart(text[end]) {
		end--
	}
	return strings.TrimRight(text[:end], " ")
}
