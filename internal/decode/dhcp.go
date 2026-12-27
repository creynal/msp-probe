package decode

import (
	"bytes"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"github.com/creynal/msp-probe/internal/inventory"
)

const (
	dhcpServerPort = 67
	dhcpClientPort = 68

	dhcpFixedSize = 236
)

// DHCP message types.
const (
	dhcpDiscover = 1
	dhcpOffer    = 2
	dhcpRequest  = 3
	dhcpAck      = 5
	dhcpNak      = 6
	dhcpRelease  = 7
)

// DHCP option codes.
const (
	optHostname    = 12
	optOverload    = 52
	optMessageType = 53
	optServerID    = 54
	optParameters  = 55
	optVendorClass = 60
	optFQDN        = 81
)

var dhcpMagic = []byte{99, 130, 83, 99}

type dhcpMessage struct {
	kind                   byte
	client                 net.HardwareAddr
	ciaddr, yiaddr, giaddr netip.Addr
	options                map[byte][]byte
}

func (p packet) dhcp(src netip.Addr, toServer bool, b []byte) ([]inventory.Observation, error) {
	m, err := parseDHCP(b, toServer)
	// A relayed message describes a client of another segment.
	if m == nil || err != nil || !m.giaddr.IsUnspecified() {
		return nil, err
	}
	if toServer {
		return p.dhcpClient(src, m)
	}
	return p.dhcpServer(src, m)
}

func (p packet) dhcpClient(src netip.Addr, m *dhcpMessage) ([]inventory.Observation, error) {
	if !bytes.Equal(m.client, p.source) {
		return nil, errors.New("DHCP : client différent de l'émetteur de la trame")
	}
	o := p.presence("dhcp", m.client)
	// Only an address already used as a source is in use. The requested one
	// may be refused, and a released one is being given up.
	if src == m.ciaddr && !src.IsUnspecified() && m.kind != dhcpRelease {
		o.IPs = []netip.Addr{src}
	}
	add := func(name, value, rule string) bool {
		if !inventory.ValidText(value) {
			return false
		}
		o.Attributes = append(o.Attributes, inventory.Attribute{Name: name, Value: value, Confidence: inventory.Medium, Rule: rule})
		return true
	}
	if !add(inventory.AttrName, fqdn(m.options[optFQDN]), "dhcp-option-81") {
		add(inventory.AttrName, clean(m.options[optHostname]), "dhcp-option-12")
	}
	add(inventory.AttrDHCPVendorClass, clean(m.options[optVendorClass]), "dhcp-option-60")
	// Other messages request a different list from the same system.
	if m.kind == dhcpDiscover || m.kind == dhcpRequest {
		add(inventory.AttrDHCPParameters, parameters(m.options[optParameters]), "dhcp-option-55")
	}
	return []inventory.Observation{o}, nil
}

func (p packet) dhcpServer(src netip.Addr, m *dhcpMessage) ([]inventory.Observation, error) {
	if m.kind != dhcpOffer && m.kind != dhcpAck && m.kind != dhcpNak {
		return nil, nil
	}
	var list []inventory.Observation
	if id, ok := netip.AddrFromSlice(m.options[optServerID]); ok && id == src {
		o := p.presence("dhcp", p.source)
		o.IPs = []netip.Addr{src}
		o.Attributes = []inventory.Attribute{{
			Name: inventory.AttrRole, Value: "dhcp_server", Confidence: inventory.Medium, Rule: "dhcp-server-message",
		}}
		list = append(list, o)
	}
	// Only an acknowledgement grants an address, and an offer or a refusal
	// says nothing certain about the client. The reply to an INFORM grants none.
	if m.kind == dhcpAck && !m.yiaddr.IsUnspecified() {
		if !inventory.AssignableIP(m.yiaddr) {
			return nil, errors.New("DHCP : adresse attribuée invalide")
		}
		o := p.presence("dhcp", m.client)
		o.Kind = inventory.Documentary
		o.Attributes = []inventory.Attribute{{
			Name: inventory.AttrDHCPLease, Value: m.yiaddr.String(), Confidence: inventory.Medium, Rule: "dhcp-ack",
		}}
		list = append(list, o)
	}
	return list, nil
}

// parseDHCP returns nil for plain BOOTP and non-Ethernet clients.
func parseDHCP(b []byte, toServer bool) (*dhcpMessage, error) {
	if len(b) < dhcpFixedSize+len(dhcpMagic) {
		return nil, errTruncated
	}
	operation := byte(2)
	if toServer {
		operation = 1
	}
	if b[0] != operation {
		return nil, errors.New("DHCP : sens du message incohérent")
	}
	if b[1] != 1 || b[2] != 6 || !bytes.Equal(b[dhcpFixedSize:dhcpFixedSize+4], dhcpMagic) {
		return nil, nil
	}
	m := &dhcpMessage{
		client:  net.HardwareAddr(b[28:34]),
		ciaddr:  netip.AddrFrom4([4]byte(b[12:16])),
		yiaddr:  netip.AddrFrom4([4]byte(b[16:20])),
		giaddr:  netip.AddrFrom4([4]byte(b[24:28])),
		options: make(map[byte][]byte),
	}
	if err := m.parseOptions(b[dhcpFixedSize+4:]); err != nil {
		return nil, err
	}
	// Option 52 extends the options into the "file" then "sname" fields.
	if overload := m.options[optOverload]; len(overload) == 1 {
		if overload[0]&1 != 0 {
			if err := m.parseOptions(b[108:236]); err != nil {
				return nil, err
			}
		}
		if overload[0]&2 != 0 {
			if err := m.parseOptions(b[44:108]); err != nil {
				return nil, err
			}
		}
	}
	kind, ok := m.options[optMessageType]
	if !ok {
		return nil, nil
	}
	if len(kind) != 1 {
		return nil, errors.New("DHCP : type de message invalide")
	}
	m.kind = kind[0]
	return m, nil
}

// parseOptions joins repeated options (RFC 3396) and tolerates a missing
// end marker, but not an option longer than the message.
func (m *dhcpMessage) parseOptions(b []byte) error {
	for len(b) > 0 {
		code := b[0]
		if code == 255 {
			return nil
		}
		if code == 0 {
			b = b[1:]
			continue
		}
		if len(b) < 2 || len(b) < 2+int(b[1]) {
			return errors.New("DHCP : option tronquée")
		}
		end := 2 + int(b[1])
		m.options[code] = append(m.options[code], b[2:end]...)
		b = b[end:]
	}
	return nil
}

// clean removes the padding some clients add after a text.
func clean(b []byte) string {
	return strings.TrimSpace(strings.TrimRight(string(b), "\x00"))
}

// fqdn decodes option 81 (RFC 4702), or returns an empty string.
func fqdn(b []byte) string {
	if len(b) < 3 {
		return ""
	}
	flags, name := b[0], b[3:]
	if flags&0x04 == 0 { // deprecated ASCII form
		return strings.TrimSuffix(clean(name), ".")
	}
	var labels []string
	for len(name) > 0 && name[0] != 0 {
		end := 1 + int(name[0])
		if name[0] > 63 || end > len(name) || bytes.IndexByte(name[1:end], '.') >= 0 {
			return ""
		}
		labels = append(labels, string(name[1:end]))
		name = name[end:]
	}
	return strings.Join(labels, ".")
}

func parameters(b []byte) string {
	codes := make([]string, len(b))
	for i, code := range b {
		codes[i] = strconv.Itoa(int(code))
	}
	return strings.Join(codes, ",")
}
