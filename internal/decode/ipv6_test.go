package decode

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"github.com/creynal/msp-probe/internal/inventory"
)

const (
	phoneMAC   = "02:11:22:00:00:05" // private address
	phoneLocal = "fe80::11:22ff:fe00:5"
	phoneIP    = "2001:db8::5"
	mdns6      = "ff02::fb"
	mdns4      = "224.0.0.251"
)

func ip6(src, dst string, next, hops byte, payload []byte) []byte {
	b := binary.BigEndian.AppendUint16([]byte{0x60, 0, 0, 0}, uint16(len(payload)))
	b = append(b, next, hops)
	b = append(append(b, netip.MustParseAddr(src).AsSlice()...), netip.MustParseAddr(dst).AsSlice()...)
	return append(b, payload...)
}

type ndp struct {
	kind, code, hops byte
	src, target      string // no target for router messages
	optionKind       byte   // 1 source, 2 target link-layer address, 0 none
	optionMAC        string
}

func (n ndp) frame() []byte {
	b := []byte{n.kind, n.code, 0, 0}
	switch n.kind {
	case 133:
		b = append(b, make([]byte, 4)...)
	case 134:
		b = append(b, 64, 0, 7, 8) // default router for 1800 s
		b = append(b, make([]byte, 8)...)
	default:
		b = append(append(b, make([]byte, 4)...), netip.MustParseAddr(n.target).AsSlice()...)
	}
	if n.optionKind != 0 {
		b = append(append(b, n.optionKind, 1), mac(n.optionMAC)...)
	}
	return ethernet("33:33:00:00:00:01", phoneMAC, 0x86dd, ip6(n.src, "ff02::1", 58, n.hops, b))
}

func TestNDP(t *testing.T) {
	router := with(present("ndp", phoneMAC, phoneLocal), inventory.AttrRole, "ipv6_router", "ndp-router-advertisement")
	seen := func(ips ...string) []inventory.Observation {
		return []inventory.Observation{present("ndp", phoneMAC, ips...)}
	}
	mld := ethernet("33:33:00:00:00:16", phoneMAC, 0x86dd, ip6(phoneLocal, "ff02::16", 0, 1, make([]byte, 16)))
	notDefault := ndp{134, 0, 255, phoneLocal, "", 1, phoneMAC}.frame()
	copy(notDefault[14+40+6:], []byte{0, 0}) // e.g. a Thread border router
	echo := ethernet("33:33:00:00:00:01", phoneMAC, 0x86dd, ip6(phoneLocal, "ff02::1", 58, 64, []byte{128, 0, 0, 0, 0, 0, 0, 0}))
	for _, tt := range []struct {
		name  string
		frame []byte
		want  []inventory.Observation
	}{
		{"solicitation", ndp{135, 0, 255, phoneIP, "2001:db8::1", 1, phoneMAC}.frame(), seen(phoneIP)},
		{"duplicate address detection claims nothing", ndp{135, 0, 255, "::", phoneIP, 0, ""}.frame(), seen()},
		{"advertisement of another own address", ndp{136, 0, 255, phoneLocal, phoneIP, 2, phoneMAC}.frame(), seen(phoneLocal, phoneIP)},
		{"advertisement of its source", ndp{136, 0, 255, phoneIP, phoneIP, 2, phoneMAC}.frame(), seen(phoneIP)},
		{"advertisement without proof of the target", ndp{136, 0, 255, phoneLocal, phoneIP, 0, ""}.frame(), seen(phoneLocal)},
		{"router solicitation", ndp{133, 0, 255, "::", "", 0, ""}.frame(), seen()},
		{"router advertisement", ndp{134, 0, 255, phoneLocal, "", 1, phoneMAC}.frame(), []inventory.Observation{router}},
		{"router advertisement without default route", notDefault, seen(phoneLocal)},
		{"multicast listener report", mld, nil},
		{"echo request", echo, nil},
	} {
		t.Run(tt.name, func(t *testing.T) { expect(t, tt.frame, tt.want) })
	}

	zeroOption := ndp{135, 0, 255, phoneIP, "2001:db8::1", 1, phoneMAC}.frame()
	zeroOption[14+40+24+1] = 0
	longOption := bytes.Clone(zeroOption)
	longOption[14+40+24+1] = 2
	for name, frame := range map[string][]byte{
		"routed packet":            ndp{135, 0, 254, phoneIP, "2001:db8::1", 1, phoneMAC}.frame(),
		"non-zero code":            ndp{135, 1, 255, phoneIP, "2001:db8::1", 1, phoneMAC}.frame(),
		"multicast target":         ndp{136, 0, 255, phoneIP, "ff02::1", 2, phoneMAC}.frame(),
		"advertised for another":   ndp{136, 0, 255, phoneLocal, phoneIP, 2, clientMAC}.frame(),
		"solicited for another":    ndp{135, 0, 255, phoneIP, "2001:db8::1", 1, clientMAC}.frame(),
		"option of zero length":    zeroOption,
		"option beyond the packet": longOption,
	} {
		reject(t, name, frame)
	}
}

func expect(t *testing.T, frame []byte, want []inventory.Observation) {
	t.Helper()
	got, err := Frame(frame, when, "eth0")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
}

func reject(t *testing.T, name string, frame []byte) {
	t.Helper()
	if got, err := Frame(frame, when, "eth0"); err == nil || got != nil {
		t.Errorf("%s: got %+v, %v, want an error", name, got, err)
	}
}

// record is a DNS resource record; the name is given as labels.
type record struct {
	name []string
	kind uint16
	ttl  uint32
	data []byte
}

func wire(labels ...string) []byte {
	var b []byte
	for _, l := range labels {
		b = append(append(b, byte(len(l))), l...)
	}
	return append(b, 0)
}

func local(labels ...string) []string { return append(labels, "local") }

func address(host, ip string) record {
	a := netip.MustParseAddr(ip)
	kind := uint16(28)
	if a.Is4() {
		kind = 1
	}
	return record{local(host), kind, 120, a.AsSlice()}
}

func srv(instance, service, host string) record {
	return record{local(instance, service, "_tcp"), 33, 120, append([]byte{0, 0, 0, 0, 2, 119}, wire(local(host)...)...)}
}

func txt(instance, service string, pairs ...string) record {
	var b []byte
	for _, p := range pairs {
		b = append(append(b, byte(len(p))), p...)
	}
	return record{local(instance, service, "_tcp"), 16, 4500, b}
}

func message(flags uint16, records ...record) []byte {
	b := []byte{0, 0, byte(flags >> 8), byte(flags), 0, 0}
	b = binary.BigEndian.AppendUint16(b, uint16(len(records)))
	b = append(b, 0, 0, 0, 0)
	for _, r := range records {
		b = append(b, wire(r.name...)...)
		b = binary.BigEndian.AppendUint16(b, r.kind)
		b = append(b, 0x80, 1) // cache flush, IN
		b = binary.BigEndian.AppendUint32(b, r.ttl)
		b = binary.BigEndian.AppendUint16(b, uint16(len(r.data)))
		b = append(b, r.data...)
	}
	return b
}

func response(records ...record) []byte { return message(0x8400, records...) }

func mdnsFrame(src, dst string, payload []byte) []byte {
	if netip.MustParseAddr(src).Is4() {
		return ethernet("01:00:5e:00:00:fb", clientMAC, 0x0800, udp4(src, dst, 5353, 5353, payload))
	}
	udp := binary.BigEndian.AppendUint16([]byte{0x14, 0xe9, 0x14, 0xe9}, uint16(8+len(payload)))
	udp = append(append(udp, 0, 0), payload...)
	return ethernet("33:33:00:00:00:fb", phoneMAC, 0x86dd, ip6(src, dst, 17, 255, udp))
}

func offers(o inventory.Observation, instance, service string, properties map[string]string) inventory.Observation {
	o.Services = append(o.Services, inventory.Service{Type: service + "._tcp", Instance: instance, Properties: properties})
	return o
}

func TestMDNS(t *testing.T) {
	host := func(name string) inventory.Observation {
		return with(present("mdns", clientMAC, clientIP), inventory.AttrName, name, "mdns-host")
	}
	bare := []inventory.Observation{present("mdns", clientMAC, clientIP)}
	goodbye := srv("Laser", "_ipp", "printer")
	goodbye.ttl = 0
	subtype := srv("Laser", "_ipp", "printer")
	subtype.name = local("_universal", "_sub", "_ipp", "_tcp")
	publicHost := address("printer", clientIP)
	publicHost.name = []string{"printer", "example", "com"}
	tooLong := txt("Laser", "_ipp", "rp="+strings.Repeat("a", 252), "ty=Laser 4.1")

	for _, tt := range []struct {
		name    string
		payload []byte
		want    []inventory.Observation
	}{
		{"query proves presence only", message(0, address("printer", clientIP)), bare},
		{"printer", response(
			srv("Laser 4.1 (étage)", "_ipp", "Printer"),
			txt("Laser 4.1 (étage)", "_ipp", "txtvers=1", "TY=ACME Laser 4.1", "rp=ipp/print", "usb_MFG=ACME", "adminurl=http://192.0.2.1/", "ty=second"),
			srv("Laser 4.1 (étage)", "_printer", "printer"),
			address("printer", clientIP),
		), []inventory.Observation{offers(offers(host("printer"),
			"Laser 4.1 (étage)", "_ipp", map[string]string{"ty": "ACME Laser 4.1", "rp": "ipp/print", "usb_mfg": "ACME"}),
			"Laser 4.1 (étage)", "_printer", nil)}},
		{"shared printers stay services of the server", response(
			srv("Laser @ srv", "_ipp", "srv"), txt("Laser @ srv", "_ipp", "ty=ACME Laser", "rp=printers/laser"),
			srv("Color @ srv", "_ipp", "srv"), txt("Color @ srv", "_ipp", "ty=ACME Color", "rp=printers/color"),
			address("srv", clientIP),
		), []inventory.Observation{offers(offers(host("srv"),
			"Color @ srv", "_ipp", map[string]string{"ty": "ACME Color", "rp": "printers/color"}),
			"Laser @ srv", "_ipp", map[string]string{"ty": "ACME Laser", "rp": "printers/laser"})}},
		{"device information", response(txt("Mac de test", "_device-info", "model=MacBookPro18,1"), address("mac", clientIP)),
			[]inventory.Observation{offers(host("mac"), "Mac de test", "_device-info", map[string]string{"model": "MacBookPro18,1"})}},

		{"homekit and apple hints", response(
			srv("Lamp", "_hap", "lamp"), txt("Lamp", "_hap", "ci=5", "md=Lamp", "id=00:11:22:00:00:0A"),
			srv("Lamp", "_companion-link", "lamp"), txt("Lamp", "_companion-link", "rpMd=Mac14,2", "rpHN=0a1b2c"),
			srv("Lamp", "_raop", "lamp"), txt("Lamp", "_raop", "am=AppleTV6,2", "pk=00"),
			address("lamp", clientIP),
		), []inventory.Observation{offers(offers(offers(host("lamp"),
			"Lamp", "_companion-link", map[string]string{"rpmd": "Mac14,2"}),
			"Lamp", "_hap", map[string]string{"ci": "5", "md": "Lamp"}),
			"Lamp", "_raop", map[string]string{"am": "AppleTV6,2"})}},

		{"reflected records of another host", response(srv("Laser", "_ipp", "printer"), address("printer", "192.168.9.9")), bare},
		{"records without address", response(srv("Laser", "_ipp", "printer")), bare},
		{"mixed hosts", response(
			srv("Laser", "_ipp", "printer"), srv("Other", "_ipp", "other"), txt("Unclear", "_device-info", "model=X"),
			address("printer", clientIP), address("other", "192.168.9.9"),
		), []inventory.Observation{offers(host("printer"), "Laser", "_ipp", nil)}},
		{"two names for one address", response(address("a", clientIP), address("b", clientIP)), bare},
		{"goodbye", response(goodbye, address("printer", clientIP)), []inventory.Observation{host("printer")}},
		{"subtype is not an instance", response(subtype, address("printer", clientIP)), []inventory.Observation{host("printer")}},
		{"name outside local", response(publicHost), bare},
		{"unsafe host name", response(address("a\x1b[2J", clientIP)), bare},
		{"unsafe instance", response(srv("a\x00b", "_ipp", "printer"), address("printer", clientIP)), []inventory.Observation{host("printer")}},
		{"unsafe service", response(srv("Laser", "_i\xffp", "printer"), address("printer", clientIP)), []inventory.Observation{host("printer")}},
		{"unsafe property", response(srv("Laser", "_ipp", "printer"), txt("Laser", "_ipp", "ty=a\nb", "rp="), address("printer", clientIP)),
			[]inventory.Observation{offers(host("printer"), "Laser", "_ipp", nil)}},
		{"longest property", response(srv("Laser", "_ipp", "printer"), tooLong, address("printer", clientIP)),
			[]inventory.Observation{offers(host("printer"), "Laser", "_ipp", map[string]string{"ty": "Laser 4.1", "rp": strings.Repeat("a", 252)})}},
	} {
		t.Run(tt.name, func(t *testing.T) { expect(t, mdnsFrame(clientIP, mdns4, tt.payload), tt.want) })
	}

	t.Run("ipv6 phone", func(t *testing.T) {
		phone := with(present("mdns", phoneMAC, phoneLocal), inventory.AttrName, "phone", "mdns-host")
		expect(t, mdnsFrame(phoneLocal, mdns6, response(address("phone", phoneLocal), address("phone", phoneIP))), []inventory.Observation{phone})
	})
	t.Run("unicast may be routed", func(t *testing.T) {
		expect(t, mdnsFrame(clientIP, serverIP, response(address("printer", clientIP))), nil)
	})
}

func TestMDNSCompression(t *testing.T) {
	// "printer.local" at offset 12, then an SRV whose name and target use it.
	b := response(address("printer", clientIP))
	localAt := byte(12 + 8)
	b[7] = 2
	b = append(b, 5)
	b = append(b, "Laser\x04_ipp\x04_tcp"...)
	b = append(b, 0xc0, localAt, 0, 33, 0, 1, 0, 0, 0, 120, 0, 8, 0, 0, 0, 0, 2, 119, 0xc0, 12)
	want := offers(with(present("mdns", clientMAC, clientIP), inventory.AttrName, "printer", "mdns-host"), "Laser", "_ipp", nil)
	expect(t, mdnsFrame(clientIP, mdns4, b), []inventory.Observation{want})
}

func TestMDNSRejects(t *testing.T) {
	raw := func(count byte, records ...byte) []byte {
		return append([]byte{0, 0, 0x84, 0, 0, 0, 0, count, 0, 0, 0, 0}, records...)
	}
	longName := []string{strings.Repeat("a", 63), strings.Repeat("b", 63), strings.Repeat("c", 63), strings.Repeat("d", 63), "local"}
	var many []record
	for range maxDNSRecords + 1 {
		many = append(many, address("a", clientIP))
	}
	shortSRV := srv("Laser", "_ipp", "printer")
	shortSRV.data = shortSRV.data[:5]
	trailing := srv("Laser", "_ipp", "printer")
	trailing.data = append(trailing.data, 0)
	for name, payload := range map[string][]byte{
		"short header":        {0, 0, 0x84},
		"missing record":      raw(1),
		"pointer to itself":   raw(1, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 1, 0, 0),
		"pointer forward":     raw(1, 0xc0, 14, 0, 0, 1, 0, 1, 0, 0, 0, 1, 0, 0),
		"pointer cut":         raw(1, 0xc0),
		"reserved label type": raw(1, 0x80, 1, 0, 0, 1, 0, 1, 0, 0, 0, 1, 0, 0),
		"label cut":           raw(1, 9, 'a'),
		"name too long":       response(record{longName, 1, 1, ip4(clientIP)}),
		"address size":        response(record{local("a"), 1, 1, []byte{1, 2, 3}}),
		"ipv6 address size":   response(record{local("a"), 28, 1, ip4(clientIP)}),
		"service too short":   response(shortSRV),
		"service trailing":    response(trailing),
		"text cut":            response(record{local("a", "_ipp", "_tcp"), 16, 1, []byte{9, 'a'}}),
		"too many records":    response(many...),
	} {
		reject(t, name, mdnsFrame(clientIP, mdns4, payload))
	}
}

func TestIPv6TruncatedAnywhere(t *testing.T) {
	for _, frame := range [][]byte{
		ndp{136, 0, 255, phoneIP, phoneIP, 2, phoneMAC}.frame(),
		mdnsFrame(phoneLocal, mdns6, response(srv("Laser", "_ipp", "phone"), address("phone", phoneLocal))),
	} {
		for n := range len(frame) {
			reject(t, "truncated", bytes.Clone(frame[:n]))
		}
	}
}

// FuzzPayloads skips the link and network headers to reach the parsers.
func FuzzPayloads(f *testing.F) {
	f.Add(uint8(0), fromClient(1, text(12, "PC-1"), option{52, []byte{3}}).frame()[42:])
	f.Add(uint8(1), fromServer(5, clientIP).frame()[42:])
	f.Add(uint8(2), response(srv("Laser", "_ipp", "printer"), txt("Laser", "_ipp", "ty=ACME"), address("printer", clientIP)))
	f.Add(uint8(3), ndp{136, 0, 255, phoneLocal, phoneIP, 2, phoneMAC}.frame()[54:])
	f.Add(uint8(4), llmnrQuery("PC-1", 255))
	f.Add(uint8(5), registration(5, "PC-1", 0, false, clientIP))
	f.Add(uint8(6), announcement(clientIP, 1, "PC-1", 0x1003))
	f.Add(uint8(7), []byte(notify("upnp:rootdevice", "http://"+clientIP+"/")))
	f.Add(uint8(8), lldpData(switchChassis, tlv(5, "sw-1"), tlv(6, "ACME\r\nv1"), tlv(7, "\x00\x14\x00\x04"), tlv(8, "\x05\x01\xc0\xa8\x01\x02\x02\x00\x00\x00\x01\x00"), tlv(127, "\x00\x12\xbb\x0aSW")))
	f.Fuzz(func(t *testing.T, parser uint8, b []byte) {
		p := packet{at: when, segment: "eth0", source: mac(clientMAC)}
		src := netip.MustParseAddr(clientIP)
		var list []inventory.Observation
		var err error
		switch parser % 9 {
		case 0:
			list, err = p.dhcp(src, true, b)
		case 1:
			list, err = p.dhcp(src, false, b)
		case 2:
			list, err = p.mdns(src, b)
		case 3:
			list, err = p.ndp(netip.MustParseAddr(phoneLocal), 255, b)
		case 4:
			list, err = p.llmnr(src, b)
		case 5:
			list, err = p.netbiosName(src, b)
		case 6:
			list, err = p.netbiosData(src, b)
		case 7:
			list, err = p.ssdp(src, b)
		case 8:
			list, err = p.lldp(b)
		}
		if err != nil && list != nil {
			t.Error("observations returned with an error")
		}
		for _, o := range list {
			for _, a := range o.Attributes {
				if !inventory.ValidText(a.Value) {
					t.Errorf("unsafe value %q", a.Value)
				}
			}
			for _, s := range o.Services {
				if !inventory.ValidText(s.Instance) {
					t.Errorf("unsafe instance %q", s.Instance)
				}
			}
		}
	})
}
