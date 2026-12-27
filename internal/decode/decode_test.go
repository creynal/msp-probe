package decode

import (
	"bytes"
	"database/sql"
	"encoding/binary"
	"net"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/creynal/msp-probe/internal/inventory"
	"github.com/creynal/msp-probe/internal/store"
)

const (
	clientMAC = "00:11:22:00:00:0a"
	serverMAC = "00:11:22:00:00:01"
	broadcast = "ff:ff:ff:ff:ff:ff"
	zeroMAC   = "00:00:00:00:00:00"
	clientIP  = "192.168.1.50"
	serverIP  = "192.168.1.1"
	zeroIP    = "0.0.0.0"
	allIP     = "255.255.255.255"
)

var when = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

func mac(s string) []byte {
	m, err := net.ParseMAC(s)
	if err != nil {
		panic(err)
	}
	return m
}

func ip4(s string) []byte { return netip.MustParseAddr(s).AsSlice() }

func ethernet(dst, src string, etherType uint16, payload []byte) []byte {
	frame := binary.BigEndian.AppendUint16(append(mac(dst), mac(src)...), etherType)
	frame = append(frame, payload...)
	for len(frame) < 60 { // Ethernet padding
		frame = append(frame, 0)
	}
	return frame
}

func arp(op byte, etherSrc, senderMAC, senderIP, targetIP string) []byte {
	p := []byte{0, 1, 8, 0, 6, 4, 0, op}
	p = append(append(p, mac(senderMAC)...), ip4(senderIP)...)
	p = append(append(p, mac(zeroMAC)...), ip4(targetIP)...)
	return ethernet(broadcast, etherSrc, 0x0806, p)
}

type option struct {
	code byte
	data []byte
}

func text(code byte, s string) option { return option{code, []byte(s)} }

type dhcp struct {
	op, kind                       byte
	etherSrc, chaddr               string
	src, dst                       string
	ciaddr, yiaddr, giaddr         string
	options, fileOptions, sOptions []option
	noEnd                          bool
}

func fromClient(kind byte, options ...option) dhcp {
	return dhcp{op: 1, kind: kind, etherSrc: clientMAC, chaddr: clientMAC, src: zeroIP, dst: allIP,
		ciaddr: zeroIP, yiaddr: zeroIP, giaddr: zeroIP, options: options}
}

func fromServer(kind byte, yiaddr string) dhcp {
	return dhcp{op: 2, kind: kind, etherSrc: serverMAC, chaddr: clientMAC, src: serverIP, dst: allIP,
		ciaddr: zeroIP, yiaddr: yiaddr, giaddr: zeroIP, options: []option{{54, ip4(serverIP)}, {51, []byte{0, 1, 0, 0}}}}
}

func encode(options []option) []byte {
	var b []byte
	for _, o := range options {
		b = append(append(b, o.code, byte(len(o.data))), o.data...)
	}
	return b
}

func (d dhcp) frame() []byte {
	b := make([]byte, 236)
	b[0], b[1], b[2] = d.op, 1, 6
	copy(b[12:], ip4(d.ciaddr))
	copy(b[16:], ip4(d.yiaddr))
	copy(b[24:], ip4(d.giaddr))
	copy(b[28:], mac(d.chaddr))
	copy(b[44:108], append(encode(d.sOptions), 255))
	copy(b[108:236], append(encode(d.fileOptions), 255))
	b = append(b, 99, 130, 83, 99)
	if d.kind != 0 {
		b = append(b, 53, 1, d.kind)
	}
	b = append(b, encode(d.options)...)
	if !d.noEnd {
		b = append(b, 255)
	}
	srcPort, dstPort := uint16(68), uint16(67)
	if d.op == 2 {
		srcPort, dstPort = dstPort, srcPort
	}
	return ethernet(broadcast, d.etherSrc, 0x0800, udp4(d.src, d.dst, srcPort, dstPort, b))
}

func udp4(src, dst string, srcPort, dstPort uint16, payload []byte) []byte {
	p := []byte{0x45, 0}
	p = binary.BigEndian.AppendUint16(p, uint16(28+len(payload)))
	p = append(p, 0, 0, 0, 0, 64, 17, 0, 0)
	p = append(append(p, ip4(src)...), ip4(dst)...)
	p = binary.BigEndian.AppendUint16(p, srcPort)
	p = binary.BigEndian.AppendUint16(p, dstPort)
	p = binary.BigEndian.AppendUint16(p, uint16(8+len(payload)))
	return append(append(p, 0, 0), payload...)
}

// present builds the expected sighting of a device on the LAN.
func present(source, mac string, ips ...string) inventory.Observation {
	o := inventory.Observation{Source: source, Kind: inventory.Presence, ObservedAt: when, Segment: "eth0", MAC: mac}
	for _, ip := range ips {
		o.IPs = append(o.IPs, netip.MustParseAddr(ip))
	}
	return o
}

func with(o inventory.Observation, name, value, rule string) inventory.Observation {
	o.Attributes = append(o.Attributes, inventory.Attribute{Name: name, Value: value, Confidence: inventory.Medium, Rule: rule})
	return o
}

func dhcpServer() inventory.Observation {
	return with(present("dhcp", serverMAC, serverIP), inventory.AttrRole, "dhcp_server", "dhcp-server-message")
}

func leased(ip string) inventory.Observation {
	o := with(present("dhcp", clientMAC), inventory.AttrDHCPLease, ip, "dhcp-ack")
	o.Kind = inventory.Documentary
	return o
}

func TestFrame(t *testing.T) {
	tagged := ethernet(broadcast, clientMAC, 0x8100, append([]byte{0, 20, 8, 6}, arp(1, clientMAC, clientMAC, clientIP, serverIP)[14:]...))
	fragment := fromClient(1).frame()
	fragment[20] = 0x20 // more fragments
	renewal := fromClient(3)
	renewal.src, renewal.ciaddr, renewal.dst = clientIP, clientIP, serverIP
	claimed := fromClient(3) // announces an address it does not use as a source
	claimed.ciaddr = clientIP
	release := fromClient(7)
	release.src, release.ciaddr, release.dst = clientIP, clientIP, serverIP
	relayedRequest := fromClient(1)
	relayedRequest.giaddr = "192.168.9.1"
	relayedReply := fromServer(5, clientIP)
	relayedReply.giaddr = "192.168.9.1"
	informReply := fromServer(5, zeroIP)
	otherServer := fromServer(5, clientIP)
	otherServer.options = []option{{54, ip4("192.168.7.7")}}
	overloaded := fromClient(1, option{52, []byte{3}})
	overloaded.fileOptions = []option{text(12, "PC-")}
	overloaded.sOptions = []option{text(12, "LONG")} // continues the same option
	noEnd := fromClient(1, text(12, "PC"))
	noEnd.noEnd = true
	bootp := fromClient(0)

	name := func(value, rule string) []inventory.Observation {
		return []inventory.Observation{with(present("dhcp", clientMAC), inventory.AttrName, value, rule)}
	}
	bare := []inventory.Observation{present("dhcp", clientMAC)}

	tests := []struct {
		name  string
		frame []byte
		want  []inventory.Observation
	}{
		{"arp request", arp(1, clientMAC, clientMAC, clientIP, serverIP), []inventory.Observation{present("arp", clientMAC, clientIP)}},
		{"arp reply", arp(2, clientMAC, clientMAC, clientIP, serverIP), []inventory.Observation{present("arp", clientMAC, clientIP)}},
		{"arp announcement", arp(1, clientMAC, clientMAC, clientIP, clientIP), []inventory.Observation{present("arp", clientMAC, clientIP)}},
		{"arp probe claims no address", arp(1, clientMAC, clientMAC, zeroIP, clientIP), []inventory.Observation{present("arp", clientMAC)}},
		{"arp unknown operation", arp(9, clientMAC, clientMAC, clientIP, serverIP), nil},
		{"other ethertype", ethernet(broadcast, clientMAC, 0x88b5, []byte{1, 2, 3}), nil},
		{"802.1Q tag belongs to another segment", tagged, nil},
		{"other udp port", ethernet(broadcast, clientMAC, 0x0800, udp4(clientIP, allIP, 68, 9999, []byte("x"))), nil},
		{"ip fragment", fragment, nil},

		{"discover without options", fromClient(1).frame(), bare},
		{"discover without end marker", noEnd.frame(), name("PC", "dhcp-option-12")},
		{"requested address is not in use", fromClient(3, option{50, ip4(clientIP)}).frame(), bare},
		{"renewal uses its address", renewal.frame(), []inventory.Observation{present("dhcp", clientMAC, clientIP)}},
		{"claimed address is not trusted", claimed.frame(), bare},
		{"released address is not in use", release.frame(), bare},
		{"relayed request", relayedRequest.frame(), nil},
		{"relayed reply", relayedReply.frame(), nil},
		{"bootp without message type", bootp.frame(), nil},

		{"client options", fromClient(1, text(12, "PC-1"), text(60, "MSFT 5.0"), option{55, []byte{1, 3, 6, 15}}).frame(),
			[]inventory.Observation{with(with(with(present("dhcp", clientMAC),
				inventory.AttrName, "PC-1", "dhcp-option-12"),
				inventory.AttrDHCPVendorClass, "MSFT 5.0", "dhcp-option-60"),
				inventory.AttrDHCPParameters, "1,3,6,15", "dhcp-option-55")}},
		{"parameters of an inform differ", fromClient(8, option{55, []byte{1, 3}}).frame(), bare},
		{"hostname with trailing nul", fromClient(1, text(12, "PC-1\x00")).frame(), name("PC-1", "dhcp-option-12")},
		{"hostname with control characters", fromClient(1, text(12, "a\x1b[2J")).frame(), bare},
		{"hostname empty", fromClient(1, text(12, "")).frame(), bare},
		{"fqdn ascii wins over hostname", fromClient(3, text(12, "PC-1"), text(81, "\x00\x00\x00PC-1.corp.example.")).frame(), name("PC-1.corp.example", "dhcp-option-81")},
		{"fqdn wire format", fromClient(3, text(81, "\x04\x00\x00\x04PC-1\x04corp\x00")).frame(), name("PC-1.corp", "dhcp-option-81")},
		{"fqdn partial wire format", fromClient(3, text(81, "\x04\x00\x00\x04PC-1")).frame(), name("PC-1", "dhcp-option-81")},
		{"fqdn malformed falls back", fromClient(3, text(12, "PC-1"), text(81, "\x04\x00\x00\x3fPC-1")).frame(), name("PC-1", "dhcp-option-12")},
		{"fqdn compression pointer", fromClient(3, text(81, "\x04\x00\x00\xc0\x00")).frame(), bare},
		{"fqdn too short", fromClient(3, text(81, "\x00")).frame(), bare},
		{"overloaded and split options", overloaded.frame(), name("PC-LONG", "dhcp-option-12")},

		{"offer is not a lease", fromServer(2, clientIP).frame(), []inventory.Observation{dhcpServer()}},
		{"nak is not a lease", fromServer(6, zeroIP).frame(), []inventory.Observation{dhcpServer()}},
		{"ack is a lease, not presence", fromServer(5, clientIP).frame(), []inventory.Observation{dhcpServer(), leased(clientIP)}},
		{"ack to an inform grants nothing", informReply.frame(), []inventory.Observation{dhcpServer()}},
		{"sender is not the declared server", otherServer.frame(), []inventory.Observation{leased(clientIP)}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Frame(tt.frame, when, "eth0")
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("got  %+v\nwant %+v", got, tt.want)
			}
			for _, o := range got {
				if err := o.Validate(); err != nil {
					t.Errorf("the inventory would reject %+v: %v", o, err)
				}
			}
		})
	}
}

func TestFrameRejects(t *testing.T) {
	badARP := func(offset int, value byte) []byte {
		f := arp(1, clientMAC, clientMAC, clientIP, serverIP)
		f[14+offset] = value
		return f
	}
	badDHCP := func(offset int, value byte) []byte {
		f := fromClient(1).frame()
		f[offset] = value
		return f
	}
	overrun := fromClient(1).frame()
	overrun = overrun[:len(overrun)-1]
	spoofed := fromClient(1)
	spoofed.etherSrc = serverMAC
	invalidLease := fromServer(5, "224.0.0.1")
	for name, frame := range map[string][]byte{
		"empty":                        nil,
		"arp hardware length":          badARP(4, 8),
		"arp protocol length":          badARP(5, 16),
		"arp sender differs":           arp(1, serverMAC, clientMAC, clientIP, serverIP),
		"arp multicast sender ip":      arp(2, clientMAC, clientMAC, "224.0.0.1", serverIP),
		"arp broadcast sender":         arp(2, broadcast, broadcast, clientIP, serverIP),
		"ip header length":             badDHCP(14, 0x44),
		"ip version":                   badDHCP(14, 0x65),
		"ip total length too long":     badDHCP(16, 0xff),
		"udp length too long":          badDHCP(38, 0xff),
		"udp length too short":         badDHCP(39, 7),
		"last byte missing":            overrun,
		"option longer than message":   fromClient(1, option{12, []byte("PC")}).cut(2),
		"option without length":        fromClient(1, option{12, nil}).cut(1),
		"message type of wrong size":   fromClient(0, option{53, []byte{1, 1}}).frame(),
		"client is not the sender":     spoofed.frame(),
		"lease of a multicast address": invalidLease.frame(),
	} {
		if got, err := Frame(frame, when, "eth0"); err == nil || got != nil {
			t.Errorf("%s: got %+v, %v, want an error", name, got, err)
		}
	}
}

// cut removes bytes from the end of the options and fixes the lengths, so
// that only the DHCP parser can notice.
func (d dhcp) cut(n int) []byte {
	d.noEnd = true
	f := d.frame()
	f = f[:len(f)-n]
	binary.BigEndian.PutUint16(f[16:], uint16(len(f)-14))
	binary.BigEndian.PutUint16(f[38:], uint16(len(f)-34))
	return f
}

func TestFrameTruncatedAnywhere(t *testing.T) {
	arpFrame := arp(1, clientMAC, clientMAC, clientIP, serverIP)[:42]
	dhcpFrame := fromClient(1, text(12, "PC-1")).frame()
	for _, frame := range [][]byte{arpFrame, dhcpFrame} {
		for n := range len(frame) {
			if got, err := Frame(bytes.Clone(frame[:n]), when, "eth0"); err == nil || got != nil {
				t.Errorf("%d of %d bytes: got %+v, %v, want an error", n, len(frame), got, err)
			}
		}
	}
}

func TestDecodedFramesInInventory(t *testing.T) {
	const fixedMAC = "00:11:22:00:00:0f"
	s, err := store.Open(t.Context(), t.TempDir()+"/s", func() time.Time { return when })
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	inspect := func(frames ...[]byte) map[string]inventory.Device {
		t.Helper()
		devices := make(map[string]inventory.Device)
		if err := s.Update(t.Context(), func(tx *sql.Tx) error {
			for _, f := range frames {
				list, err := Frame(f, when, "eth0")
				if err != nil {
					return err
				}
				for _, o := range list {
					if _, err := inventory.Apply(t.Context(), tx, o); err != nil {
						return err
					}
				}
			}
			all, err := inventory.Read(t.Context(), tx, inventory.Freshness{Now: when})
			for _, d := range all {
				devices[d.Interfaces[0].MAC] = d
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return devices
	}

	got := inspect(
		arp(2, fixedMAC, fixedMAC, "192.168.1.9", serverIP),
		fromServer(2, clientIP).frame(),
	)
	if d := got[fixedMAC]; len(d.Addresses) != 1 || d.LastSeen == nil || len(d.Attributes) != 0 {
		t.Errorf("fixed address device = %+v, want present without any lease", d)
	}
	if _, ok := got[clientMAC]; ok || len(got) != 2 {
		t.Errorf("an offer created its client: %+v", got)
	}

	got = inspect(fromServer(5, clientIP).frame())
	if d := got[clientMAC]; d.LastSeen != nil || len(d.Addresses) != 0 || d.Attributes[inventory.AttrDHCPLease].Value != clientIP {
		t.Errorf("after an ack: %+v, want a lease without presence nor address", d)
	}

	got = inspect(arp(1, clientMAC, clientMAC, clientIP, clientIP))
	if d := got[clientMAC]; d.LastSeen == nil || len(d.Addresses) != 1 {
		t.Errorf("after an announcement: %+v, want presence and address", d)
	}
}

func FuzzFrame(f *testing.F) {
	f.Add(arp(1, clientMAC, clientMAC, clientIP, serverIP))
	f.Add(fromClient(1, text(12, "PC-1"), text(60, "MSFT 5.0"), option{55, []byte{1, 3}}, text(81, "\x04\x00\x00\x04PC-1\x00"), option{52, []byte{3}}).frame())
	f.Add(fromServer(5, clientIP).frame())
	f.Add(ndp{136, 0, 255, phoneLocal, phoneIP, 2, phoneMAC}.frame())
	f.Add(mdnsFrame(phoneLocal, mdns6, response(srv("Laser", "_ipp", "phone"), txt("Laser", "_ipp", "ty=ACME"), address("phone", phoneLocal))))
	f.Fuzz(func(t *testing.T, frame []byte) {
		before := bytes.Clone(frame)
		list, err := Frame(frame, when, "eth0")
		if !bytes.Equal(before, frame) {
			t.Error("input modified")
		}
		if err != nil && list != nil {
			t.Error("observations returned with an error")
		}
		for _, o := range list {
			if err := o.Validate(); err != nil {
				t.Errorf("invalid observation %+v: %v", o, err)
			}
			for _, a := range o.Attributes {
				if strings.ContainsAny(a.Value, "\x00\n\x1b") {
					t.Errorf("unsafe value %q", a.Value)
				}
			}
		}
	})
}
