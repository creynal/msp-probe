package decode

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"github.com/creynal/msp-probe/internal/inventory"
)

const (
	llmnr4, llmnr6 = "224.0.0.252", "ff02::1:3"
	ssdp4, ssdp6   = "239.255.255.250", "ff02::c"
	netBroadcast   = "192.168.1.255"
	switchChassis  = "00:11:22:00:00:20"
	switchPort     = "00:11:22:00:00:21"
	lldpGroup      = "01:80:c2:00:00:0e"
)

func llmnrQuery(name string, kind uint16) []byte {
	b := append([]byte{0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0}, wire(name)...)
	return binary.BigEndian.AppendUint16(binary.BigEndian.AppendUint16(b, kind), 1)
}

func netbiosWire(name string, suffix byte) []byte {
	raw := append([]byte(fmt.Sprintf("%-15s", name)), suffix)
	b := []byte{32}
	for _, c := range raw {
		b = append(b, 'A'+c>>4, 'A'+c&15)
	}
	return append(b, 0)
}

func registration(operation byte, name string, suffix byte, group bool, owner string) []byte {
	b := append([]byte{0, 1, operation << 3, 0x10, 0, 1, 0, 0, 0, 0, 0, 1}, netbiosWire(name, suffix)...)
	b = append(b, 0, 0x20, 0, 1, 0xc0, 12, 0, 0x20, 0, 1, 0, 0, 0, 0, 0, 6, 0, 0)
	if group {
		b[len(b)-2] = 0x80
	}
	return append(b, ip4(owner)...)
}

func announcement(src string, command byte, name string, server uint32) []byte {
	b := append([]byte{0x11, 2, 0, 1}, ip4(src)...)
	b = append(b, 0, 138, 0, 0, 0, 0)
	b = append(append(b, netbiosWire(name, 0)...), netbiosWire("WORKGROUP", 0x1d)...)
	smb := make([]byte, 32)
	copy(smb, "\xffSMB\x25")
	b = append(append(append(b, smb...), 17), make([]byte, 34)...)
	b = append(append(b, 0, 0), "\\MAILSLOT\\BROWSE\x00"...)
	b = append(b, command, 0, 0, 0, 0, 0)
	b = append(append(b, name...), make([]byte, 16-len(name))...)
	b = binary.LittleEndian.AppendUint32(append(b, 10, 0), server)
	return append(b, 15, 1, 0x55, 0xaa, 0)
}

func notify(kind, location string) string {
	return "NOTIFY * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nCACHE-CONTROL: max-age=1800\r\nLocation: " + location +
		"\r\nSERVER: ACME/1.0 UPnP/1.1 Box/2.3\r\nNT: " + kind + "\r\nNTS: ssdp:alive\r\nUSN: uuid:0::" + kind + "\r\n\r\n"
}

func tlv(kind int, value string) []byte {
	return append(binary.BigEndian.AppendUint16(nil, uint16(kind<<9|len(value))), value...)
}

func lldpData(chassis string, rest ...[]byte) []byte {
	b := append(tlv(1, "\x04"+string(mac(chassis))), tlv(2, "\x05port 3")...)
	b = append(b, tlv(3, "\x00\x78")...)
	for _, r := range rest {
		b = append(b, r...)
	}
	return b
}

func lldpFrame(source string, data []byte) []byte { return ethernet(lldpGroup, source, 0x88cc, data) }

func multicast(src, dst string, port uint16, payload []byte) []byte {
	if netip.MustParseAddr(src).Is4() {
		return ethernet("01:00:5e:00:00:fc", clientMAC, 0x0800, udp4(src, dst, 50000, port, payload))
	}
	udp := binary.BigEndian.AppendUint16(nil, 50000)
	udp = binary.BigEndian.AppendUint16(binary.BigEndian.AppendUint16(udp, port), uint16(8+len(payload)))
	return ethernet("33:33:00:01:00:03", phoneMAC, 0x86dd, ip6(src, dst, 17, 1, append(append(udp, 0, 0), payload...)))
}

func netbiosFrame(port uint16, payload []byte) []byte {
	return ethernet(broadcast, clientMAC, 0x0800, udp4(clientIP, netBroadcast, port, port, payload))
}

func low(o inventory.Observation, name, value, rule string) inventory.Observation {
	o = with(o, name, value, rule)
	o.Attributes[len(o.Attributes)-1].Confidence = inventory.Low
	return o
}

func TestLLMNR(t *testing.T) {
	sender := present("llmnr", clientMAC, clientIP)
	response := llmnrQuery("PC-1", 255)
	response[2] = 0x80
	for name, tt := range map[string]struct {
		frame []byte
		want  []inventory.Observation
	}{
		"own name":        {multicast(clientIP, llmnr4, 5355, llmnrQuery("PC-1", 255)), []inventory.Observation{low(sender, "name", "PC-1", "llmnr-own-name")}},
		"ipv6":            {multicast(phoneLocal, llmnr6, 5355, llmnrQuery("PC-2", 255)), []inventory.Observation{low(present("llmnr", phoneMAC, phoneLocal), "name", "PC-2", "llmnr-own-name")}},
		"name looked for": {multicast(clientIP, llmnr4, 5355, llmnrQuery("SRV", 1)), []inventory.Observation{sender}},
		"control bytes":   {multicast(clientIP, llmnr4, 5355, llmnrQuery("a\x1b[2J", 255)), []inventory.Observation{sender}},
		"response":        {multicast(clientIP, llmnr4, 5355, response), []inventory.Observation{sender}},
		"other group":     {multicast(clientIP, ssdp4, 5355, llmnrQuery("PC-1", 255)), nil},
		"unicast":         {multicast(clientIP, serverIP, 5355, llmnrQuery("PC-1", 255)), nil},
	} {
		t.Run(name, func(t *testing.T) { expect(t, tt.frame, tt.want) })
	}
	truncated := llmnrQuery("PC-1", 255)
	for n := range len(truncated) {
		reject(t, fmt.Sprintf("%d bytes", n), multicast(clientIP, llmnr4, 5355, truncated[:n]))
	}
}

func TestNetBIOS(t *testing.T) {
	sender := present("netbios", clientMAC, clientIP)
	named := []inventory.Observation{low(sender, "name", "PC-1", "netbios-registration")}
	server := []inventory.Observation{with(low(sender, "name", "SRV-1", "netbios-browser"), inventory.AttrNetBIOSServer, "0x0084102b", "netbios-browser")}
	only := []inventory.Observation{sender}
	routed := netbiosFrame(137, registration(5, "PC-1", 0, false, clientIP))
	routed[22] = 127
	unicast := from(clientMAC, netbiosFrame(137, registration(5, "PC-1", 0, false, clientIP)))
	copy(unicast, mac(serverMAC))
	response := registration(5, "PC-1", 0, false, clientIP)
	response[2] |= 0x80
	fragment := announcement(clientIP, 1, "SRV-1", 0x84102b)
	fragment[1] |= 1
	for name, tt := range map[string]struct {
		frame []byte
		want  []inventory.Observation
	}{
		"registration":         {netbiosFrame(137, registration(5, "PC-1", 0, false, clientIP)), named},
		"refresh, server":      {netbiosFrame(137, registration(8, "PC-1", 0x20, false, clientIP)), named},
		"workgroup":            {netbiosFrame(137, registration(5, "WORKGROUP", 0, true, clientIP)), only},
		"person":               {netbiosFrame(137, registration(5, "JANE", 3, false, clientIP)), only},
		"for another":          {netbiosFrame(137, registration(5, "PC-1", 0, false, serverIP)), only},
		"query":                {netbiosFrame(137, registration(0, "SRV", 0x20, false, clientIP)), only},
		"release":              {netbiosFrame(137, registration(6, "PC-1", 0, false, clientIP)), only},
		"response":             {netbiosFrame(137, response), only},
		"accented name":        {netbiosFrame(137, registration(5, "PC-\xe9", 0, false, clientIP)), only},
		"relayed by a router":  {routed, nil},
		"unicast":              {unicast, nil},
		"host announcement":    {netbiosFrame(138, announcement(clientIP, 1, "SRV-1", 0x84102b)), server},
		"master browser":       {netbiosFrame(138, announcement(clientIP, 15, "SRV-1", 0x84102b)), server},
		"workgroup announced":  {netbiosFrame(138, announcement(clientIP, 12, "WORKGROUP", 0x80001000)), only},
		"announced by another": {netbiosFrame(138, announcement(serverIP, 1, "SRV-1", 0x84102b)), only},
		"fragment":             {netbiosFrame(138, fragment), only},
	} {
		t.Run(name, func(t *testing.T) { expect(t, tt.frame, tt.want) })
	}
	name, data := registration(5, "PC-1", 0, false, clientIP), announcement(clientIP, 1, "SRV-1", 0x84102b)
	for n := range len(name) {
		reject(t, fmt.Sprintf("registration of %d bytes", n), netbiosFrame(137, name[:n]))
	}
	header := 14 + 34 + 34 + 33 // a message cut before is another kind of message
	for n := range len(data) - 1 {
		if n < 14+68 || n >= header && n < header+36 || n >= header+36+17+1 && n < header+36+17+32 {
			reject(t, fmt.Sprintf("announcement of %d bytes", n), netbiosFrame(138, data[:n]))
		}
	}
	bad := bytes.Clone(name)
	bad[13] = 'Q'
	reject(t, "letter out of range", netbiosFrame(137, bad))
}

func TestSSDP(t *testing.T) {
	const gateway = "urn:schemas-upnp-org:device:InternetGatewayDevice:1"
	sender := present("ssdp", clientMAC, clientIP)
	own := "http://" + clientIP + ":49152/desc.xml"
	announced := func(o inventory.Observation, kind string) []inventory.Observation {
		o.Services = []inventory.Service{{Type: kind, Instance: "upnp", Properties: map[string]string{"server": "ACME/1.0 UPnP/1.1 Box/2.3"}}}
		return []inventory.Observation{o}
	}
	only := []inventory.Observation{sender}
	frame := func(text string) []byte { return multicast(clientIP, ssdp4, 1900, []byte(text)) }
	for name, tt := range map[string]struct {
		frame []byte
		want  []inventory.Observation
	}{
		"gateway": {frame(notify(gateway, own)), announced(sender, "upnp:InternetGatewayDevice")},
		"ipv6": {multicast(phoneLocal, ssdp6, 1900, []byte(notify(gateway, "http://["+phoneLocal+"]:80/"))),
			announced(present("ssdp", phoneMAC, phoneLocal), "upnp:InternetGatewayDevice")},
		"service":           {frame(notify("urn:schemas-upnp-org:service:WANIPConnection:1", own)), only},
		"root device":       {frame(notify("upnp:rootdevice", own)), only},
		"device of another": {frame(notify(gateway, "http://192.168.1.99/desc.xml")), only},
		"malicious url":     {frame(notify(gateway, "http://evil.example/"+clientIP)), only},
		"credentials":       {frame(notify(gateway, "http://"+clientIP+"@evil.example/")), only},
		"file url":          {frame(notify(gateway, "file:///etc/passwd")), only},
		"unreadable url":    {frame(notify(gateway, "http://[::1")), only},
		"leaving":           {frame(strings.Replace(notify(gateway, own), "ssdp:alive", "ssdp:byebye", 1)), only},
		"search":            {frame("M-SEARCH * HTTP/1.1\r\nST: ssdp:all\r\n\r\n"), only},
		"type with a space": {frame(notify("urn:x:device:a b:1", own)), only},
		"unicast":           {multicast(clientIP, serverIP, 1900, []byte(notify(gateway, own))), nil},
	} {
		t.Run(name, func(t *testing.T) { expect(t, tt.frame, tt.want) })
	}
	got, _ := Frame(frame(notify(gateway, own)), when, "eth0")
	if strings.Contains(fmt.Sprintf("%+v", got), "http") {
		t.Errorf("an address is kept: %+v", got)
	}
	text := notify(gateway, own)
	for n := range len(text) {
		reject(t, fmt.Sprintf("%d bytes", n), frame(text[:n]))
	}
	for name, text := range map[string]string{
		"repeated header":  strings.Replace(text, "HOST:", "NT: x\r\nHOST:", 1),
		"no colon":         strings.Replace(text, "HOST:", "HOST", 1)[:40] + "\r\nx\r\n\r\n",
		"endless headers":  strings.Replace(text, "\r\n\r\n", "\r\n"+manyHeaders(100)+"\r\n", 1),
		"binary":           "\x00\x01\x02",
		"only line breaks": "NOTIFY * HTTP/1.1\r\n",
	} {
		if name == "endless headers" {
			// Reading stops at the limit: the rest is ignored.
			if got, err := Frame(frame(text), when, "eth0"); err != nil || len(got) != 1 {
				t.Errorf("%s: %+v, %v", name, got, err)
			}
			continue
		}
		reject(t, name, frame(text))
	}
}

func manyHeaders(n int) string {
	var b strings.Builder
	for i := range n {
		fmt.Fprintf(&b, "X-%d: y\r\n", i)
	}
	return b.String()
}

func TestLLDP(t *testing.T) {
	neighbor := present("lldp", switchChassis)
	full := lldpData(switchChassis, tlv(4, "Port 3"), tlv(5, "sw-accueil"), tlv(6, "ACME SW-24\r\nVersion 1.2"), tlv(7, "\x00\x14\x00\x04"),
		tlv(8, "\x05\x01\xc0\xa8\x0a\x02\x02\x00\x00\x00\x01\x00"), tlv(127, "\x00\x12\xbb\x08SERIAL-1"), tlv(127, "\x00\x12\xbb\x09ACME"), tlv(127, "\x00\x12\xbb\x0aSW-24"),
		tlv(127, "\x00\x80\xc2\x01\x00\x01"), tlv(0, ""))
	described := with(neighbor, "name", "sw-accueil", "lldp-system-name")
	described = with(described, inventory.AttrLLDPDescription, "ACME SW-24 Version 1.2", "lldp-description")
	described = with(described, inventory.AttrLLDPCapabilities, "bridge", "lldp-capabilities")
	described = with(described, inventory.AttrManagementIP, "192.168.10.2", "lldp-management-address")
	described = with(described, "vendor", "ACME", "lldp-med-inventory")
	described = with(described, "model", "SW-24", "lldp-med-inventory")
	otherChassis := append(append(tlv(1, "\x05\x01\xc0\xa8\x01\x33"), tlv(2, "\x03"+string(mac(switchPort)))...), tlv(3, "\x00\x78")...)
	for name, tt := range map[string]struct {
		data []byte
		want inventory.Observation
	}{
		"switch":            {full, described},
		"minimum":           {append(lldpData(switchChassis), tlv(0, "")...), neighbor},
		"chassis by ip":     {append(otherChassis, tlv(0, "")...), present("lldp", switchPort)},
		"leaving":           {append(append(append(tlv(1, "\x04"+string(mac(switchChassis))), tlv(2, "\x05x")...), tlv(3, "\x00\x00")...), tlv(5, "sw")...), neighbor},
		"nothing enabled":   {append(lldpData(switchChassis, tlv(7, "\x00\x14\x00\x00")), tlv(0, "")...), neighbor},
		"loopback address":  {append(lldpData(switchChassis, tlv(8, "\x05\x01\x7f\x00\x00\x01\x02\x00\x00\x00\x01\x00")), tlv(0, "")...), neighbor},
		"empty description": {append(lldpData(switchChassis, tlv(6, "\r\n")), tlv(0, "")...), neighbor},
	} {
		t.Run(name, func(t *testing.T) { expect(t, lldpFrame(switchPort, tt.data), []inventory.Observation{tt.want}) })
	}
	long, err := Frame(lldpFrame(switchPort, append(lldpData(switchChassis, tlv(6, "x"+strings.Repeat("é", 250))), tlv(0, "")...)), when, "eth0")
	if err != nil || len(long) != 1 || len(long[0].Attributes) != 1 || long[0].Attributes[0].Value != "x"+strings.Repeat("é", 99) {
		t.Errorf("long description: %+v, %v", long, err)
	}

	p := packet{at: when, segment: "eth0", source: mac(switchPort)}
	starts := map[int]bool{0: true} // cut between two elements, the rest is missing
	for i, n := 0, 0; n < len(full); i++ {
		n += 2 + int(binary.BigEndian.Uint16(full[n:])&0x1ff)
		starts[n] = i >= 2
	}
	starts[0] = false
	for n := range len(full) {
		if got, err := p.lldp(full[:n]); (err == nil) != starts[n] {
			t.Errorf("%d of %d bytes: %+v, %v", n, len(full), got, err)
		}
	}
	for name, data := range map[string][]byte{
		"wrong order":          append(tlv(2, "\x05x"), lldpData(switchChassis)...),
		"repeated name":        lldpData(switchChassis, tlv(5, "a"), tlv(5, "b")),
		"end too early":        append(tlv(1, "\x04"+string(mac(switchChassis))), tlv(0, "")...),
		"short chassis":        append(append(tlv(1, "\x04\x00"), tlv(2, "\x05x")...), tlv(3, "\x00\x78")...),
		"multicast chassis":    lldpData(lldpGroup),
		"capabilities size":    lldpData(switchChassis, tlv(7, "\x00")),
		"management overflow":  lldpData(switchChassis, tlv(8, "\xff\x01")),
		"organization missing": lldpData(switchChassis, tlv(127, "\x00")),
	} {
		reject(t, name, lldpFrame(switchPort, data))
	}
	if _, err := p.lldp(lldpData(switchChassis, tlv(8, "\x00\x01"))); err != nil {
		t.Errorf("management address without value: %v", err)
	}
}

// TestNeighborsFrames keeps testdata/voisinage in step with its description.
func TestNeighborsFrames(t *testing.T) {
	const (
		box, boxIP   = serverMAC, serverIP
		pc, pcIP     = clientMAC, clientIP
		dc, dcIP     = "00:11:22:00:00:0b", "192.168.1.10"
		nas, nasIP   = "00:11:22:00:00:0c", "192.168.1.11"
		phone        = "00:11:22:00:00:0d"
		player, plIP = "00:11:22:00:00:0e", "192.168.1.54"
		liar, liarIP = "00:11:22:00:00:0f", "192.168.1.66"
	)
	udp := func(source, src, dst string, port uint16, payload []byte) []byte {
		group := "01:00:5e:7f:ff:fa"
		if dst == netBroadcast {
			group = broadcast
		}
		return ethernet(group, source, 0x0800, udp4(src, dst, port, port, payload))
	}
	const upnp = "urn:schemas-upnp-org:device:"
	add, finish := framesFile(t, "voisinage")
	defer finish()
	add(0, "Box : UPnP", udp(box, boxIP, ssdp4, 1900, []byte(notify(upnp+"InternetGatewayDevice:1", "http://"+boxIP+":5000/"))))
	add(1, "PC Windows : LLMNR, vérifie que son nom est libre", udp(pc, pcIP, llmnr4, 5355, llmnrQuery("PC-COMPTA", 255)))
	add(1, "PC Windows : LLMNR, cherche un autre nom", udp(pc, pcIP, llmnr4, 5355, llmnrQuery("ancien-serveur", 1)))
	add(2, "PC Windows : enregistre son nom NetBIOS", udp(pc, pcIP, netBroadcast, 137, registration(5, "PC-COMPTA", 0, false, pcIP)))
	add(2, "PC Windows : annonce au voisinage réseau", udp(pc, pcIP, netBroadcast, 138, announcement(pcIP, 1, "PC-COMPTA", 0x11003)))
	add(3, "Contrôleur de domaine : annonce au voisinage réseau", udp(dc, dcIP, netBroadcast, 138, announcement(dcIP, 15, "SRV-AD", 0x84102b)))
	add(4, "NAS sous Samba : annonce au voisinage réseau", udp(nas, nasIP, netBroadcast, 138, announcement(nasIP, 1, "NAS", 0x809a03)))
	add(5, "Switch administrable : LLDP", lldpFrame(switchPort, append(lldpData(switchChassis, tlv(5, "sw-accueil"), tlv(6, "ACME SW-24\r\nVersion 1.2"),
		tlv(7, "\x00\x14\x00\x04"), tlv(8, "\x05\x01\xc0\xa8\x0a\x02\x02\x00\x00\x00\x01\x00")), tlv(0, "")...)))
	add(6, "Téléphone IP : LLDP-MED", lldpFrame(phone, append(lldpData(phone, tlv(7, "\x00\x24\x00\x24"), tlv(127, "\x00\x12\xbb\x09ACME"), tlv(127, "\x00\x12\xbb\x0aT-42")), tlv(0, "")...)))
	add(7, "Enceinte : UPnP", udp(player, plIP, ssdp4, 1900, []byte(notify(upnp+"ZonePlayer:1", "http://"+plIP+":1400/xml"))))
	add(8, "Imposteur : URL vers une autre machine, à ne jamais visiter", udp(liar, liarIP, ssdp4, 1900, []byte(notify(upnp+"InternetGatewayDevice:1", "http://192.168.1.200:8080/piege"))))
}
