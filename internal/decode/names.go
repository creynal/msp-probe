package decode

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"github.com/creynal/msp-probe/internal/inventory"
)

const (
	llmnrPort       = 5355
	netbiosNamePort = 137
	netbiosDataPort = 138

	dnsTypeNB  = 0x20
	dnsTypeANY = 255
)

var (
	llmnrGroup4 = netip.MustParseAddr("224.0.0.252")
	llmnrGroup6 = netip.MustParseAddr("ff02::1:3")
)

// llmnr reads the queries, the only multicast messages. A query names the
// machine being looked for, except when its sender checks that nobody else
// uses its own name: only then is the type ANY used.
func (p packet) llmnr(src netip.Addr, b []byte) ([]inventory.Observation, error) {
	if len(b) < dnsHeaderSize {
		return nil, errDNS
	}
	o := p.presence("llmnr", p.source)
	o.IPs = []netip.Addr{src}
	if b[2]&0xf8 != 0 || binary.BigEndian.Uint16(b[4:]) != 1 {
		return []inventory.Observation{o}, nil // not a query
	}
	name, end, err := parseDNSName(b, dnsHeaderSize)
	if err != nil {
		return nil, err
	}
	if end+4 > len(b) {
		return nil, errDNS
	}
	if binary.BigEndian.Uint16(b[end:]) == dnsTypeANY && len(name) == 1 && inventory.ValidText(name[0]) {
		o.Attributes = []inventory.Attribute{{Name: inventory.AttrName, Value: name[0], Confidence: inventory.Low, Rule: "llmnr-own-name"}}
	}
	return []inventory.Observation{o}, nil
}

var errNetBIOS = errors.New("NetBIOS : message invalide")

// NetBIOS name suffixes held by a machine, not by a group or a person.
const (
	netbiosWorkstation = 0x00
	netbiosServer      = 0x20
)

// netbiosName reads broadcast messages. Only a registration tells the name
// of its sender; a query names the machine being looked for.
func (p packet) netbiosName(src netip.Addr, b []byte) ([]inventory.Observation, error) {
	if len(b) < dnsHeaderSize {
		return nil, errNetBIOS
	}
	o := p.presence("netbios", p.source)
	o.IPs = []netip.Addr{src}
	operation := b[2] >> 3 // with the response bit
	registers := operation == 5 || operation == 8 || operation == 9 || operation == 15
	if !registers || binary.BigEndian.Uint16(b[4:]) != 1 || binary.BigEndian.Uint16(b[10:]) != 1 {
		return []inventory.Observation{o}, nil
	}
	encoded, end, err := parseDNSName(b, dnsHeaderSize)
	if err != nil {
		return nil, err
	}
	if _, end, err = parseDNSName(b, end+4); err != nil {
		return nil, err
	}
	if end+16 > len(b) || binary.BigEndian.Uint16(b[end:]) != dnsTypeNB || binary.BigEndian.Uint16(b[end+8:]) != 6 {
		return nil, errNetBIOS
	}
	if len(encoded) == 0 {
		return nil, errNetBIOS
	}
	name, suffix, err := decodeNetBIOS(encoded[0])
	if err != nil {
		return nil, err
	}
	group := b[end+10]&0x80 != 0
	owner := netip.AddrFrom4([4]byte(b[end+12 : end+16]))
	if !group && owner == src && (suffix == netbiosWorkstation || suffix == netbiosServer) && inventory.ValidText(name) {
		o.Attributes = []inventory.Attribute{{Name: inventory.AttrName, Value: name, Confidence: inventory.Low, Rule: "netbios-registration"}}
	}
	return []inventory.Observation{o}, nil
}

// decodeNetBIOS reverses the first-level encoding: a letter per half-byte.
func decodeNetBIOS(label string) (name string, suffix byte, err error) {
	if len(label) != 32 {
		return "", 0, errNetBIOS
	}
	raw := make([]byte, 16)
	for i := range raw {
		high, low := label[2*i]-'A', label[2*i+1]-'A'
		if high > 15 || low > 15 {
			return "", 0, errNetBIOS
		}
		raw[i] = high<<4 | low
	}
	return strings.TrimRight(string(raw[:15]), " \x00"), raw[15], nil
}

const (
	netbiosDataHeader = 14
	smbHeader         = 32
	browseMailslot    = `\MAILSLOT\BROWSE` + "\x00"

	browserHost        = 1  // announcement of a machine
	browserLocalMaster = 15 // same content, from the master browser
)

// netbiosData reads the announcements of the computer browser.
func (p packet) netbiosData(src netip.Addr, b []byte) ([]inventory.Observation, error) {
	if len(b) < netbiosDataHeader {
		return nil, errNetBIOS
	}
	o := p.presence("netbios", p.source)
	o.IPs = []netip.Addr{src}
	// Forwarded, or only a part of a longer message.
	if netip.AddrFrom4([4]byte(b[4:8])) != src || b[0] < 0x10 || b[0] > 0x12 || b[1]&1 != 0 || binary.BigEndian.Uint16(b[12:]) != 0 {
		return []inventory.Observation{o}, nil
	}
	end := netbiosDataHeader
	var err error
	for range 2 { // sender and recipient
		if _, end, err = parseDNSName(b, end); err != nil {
			return nil, err
		}
	}
	smb := b[end:]
	if len(smb) < smbHeader+1 || !bytes.HasPrefix(smb, []byte("\xffSMB\x25")) {
		return []inventory.Observation{o}, nil
	}
	// The parameters, their count first, then the size of what follows.
	start := smbHeader + 1 + 2*int(smb[smbHeader]) + 2
	if start > len(smb) {
		return nil, errNetBIOS
	}
	content, ok := bytes.CutPrefix(smb[start:], []byte(browseMailslot))
	if !ok || len(content) == 0 || content[0] != browserHost && content[0] != browserLocalMaster {
		return []inventory.Observation{o}, nil
	}
	if len(content) < 32 {
		return nil, errNetBIOS
	}
	name, _, _ := strings.Cut(string(content[6:22]), "\x00")
	if inventory.ValidText(name) {
		o.Attributes = append(o.Attributes, inventory.Attribute{Name: inventory.AttrName, Value: name, Confidence: inventory.Low, Rule: "netbios-browser"})
	}
	// The version and the comment that surround it are chosen freely by
	// servers imitating Windows.
	o.Attributes = append(o.Attributes, inventory.Attribute{Name: inventory.AttrNetBIOSServer, Confidence: inventory.Medium, Rule: "netbios-browser",
		Value: fmt.Sprintf("0x%08x", binary.LittleEndian.Uint32(content[24:28]))})
	return []inventory.Observation{o}, nil
}
