package identify

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/creynal/msp-probe/internal/inventory"
)

var deviceIP = netip.MustParseAddr("192.168.1.10")

// script answers what was prepared and keeps what it receives.
type script struct {
	io.Reader
	sent bytes.Buffer
}

func (s *script) Write(p []byte) (int, error) { return s.sent.Write(p) }

func play(protocol, answer string) (string, string, error) {
	s := &script{Reader: strings.NewReader(answer)}
	list, err := protocols[protocol].read(s, deviceIP)
	var out []string
	for _, a := range list {
		out = append(out, a.Name+"="+a.Value)
	}
	return strings.Join(out, "|"), s.sent.String(), err
}

func TestSSH(t *testing.T) {
	for answer, want := range map[string]string{
		"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\nbinary": "ssh_banner=SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13",
		"Welcome\r\nSSH-2.0-dropbear\n":                    "ssh_banner=SSH-2.0-dropbear",
		"SSH-2.0-\x1b[31mred\r\n":                          "ssh_banner=SSH-2.0-[31mred",
	} {
		got, sent, err := play("ssh", answer)
		if got != want || sent != "SSH-2.0-msp_probe_inventory\r\n" || err != nil {
			t.Errorf("%q: %q, sent %q, %v", answer, got, sent, err)
		}
	}
	for _, answer := range []string{"", "SSH-2.0-cut", "220 FTP\r\n", strings.Repeat("x\r\n", 50), strings.Repeat("x", 5000)} {
		if got, sent, err := play("ssh", answer); got != "" || sent != "" || err == nil {
			t.Errorf("%.20q accepted: %q, sent %q", answer, got, sent)
		}
	}
}

func TestHTTP(t *testing.T) {
	for answer, want := range map[string]string{
		"HTTP/1.1 200 OK\r\nServer: nginx\r\nContent-Length: 52\r\n\r\n<html><title lang=fr>\n Caf&eacute;  &amp; Co </title></html>": "http_server=nginx|http_title=Café & Co",
		"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"ACME NVR\"\r\n\r\n":                                             "http_realm=ACME NVR",
		"HTTP/1.1 302 Found\r\nLocation: http://192.0.2.1/\r\nServer: a\r\n\r\n":                                                      "http_server=a",
		"HTTP/1.1 200 OK\r\nServer: HP HTTP Server; HP LaserJet M404 - W1A53A; Serial Number: SECRET1; Built: 2020\r\n\r\n":           "http_server=HP HTTP Server; HP LaserJet M404 - W1A53A; Built: 2020",
		"HTTP/1.1 204 No Content\r\n\r\n":                                   "",
		"HTTP/1.1 200 OK\r\nContent-Length: 9999\r\n\r\n<title>cut</title>": "http_title=cut",
	} {
		got, sent, err := play("http", answer)
		if got != want || err != nil {
			t.Errorf("%q: %q, %v", answer, got, err)
		}
		if strings.Count(sent, "GET ") != 1 || !strings.HasPrefix(sent, "GET / HTTP/1.1\r\nHost: 192.168.1.10\r\nUser-Agent: msp-probe-inventory\r\n") ||
			strings.Contains(sent, "Authorization") {
			t.Errorf("sent %q", sent)
		}
	}
	for _, answer := range []string{"", "SSH-2.0-x\r\n", "HTTP/1.1 200"} {
		if got, _, err := play("http", answer); got != "" || err == nil {
			t.Errorf("%q accepted: %q", answer, got)
		}
	}
}

func ippAnswer(status uint16, values ...string) string {
	b := []byte{1, 1, byte(status >> 8), byte(status), 0, 0, 0, 1, ippOperation}
	add := func(tag byte, name, value string) {
		b = append(binary.BigEndian.AppendUint16(append(b, tag), uint16(len(name))), name...)
		b = append(binary.BigEndian.AppendUint16(b, uint16(len(value))), value...)
	}
	add(ippCharset, "attributes-charset", "utf-8")
	b = append(b, ippPrinter)
	for i := 0; i < len(values); i += 2 {
		add(ippText, values[i], values[i+1])
	}
	return string(append(b, ippEnd))
}

func overHTTP(server, body string) string {
	return fmt.Sprintf("HTTP/1.1 200 OK\r\nServer: %s\r\nContent-Type: application/ipp\r\nContent-Length: %d\r\n\r\n%s", server, len(body), body)
}

func TestIPP(t *testing.T) {
	full := ippAnswer(0, "printer-make-and-model", "ACME Laser 42", "printer-device-id", "SN:SECRET1;MFG:ACME;MDL:Laser 42;")
	got, sent, err := play("ipp", overHTTP("ACME", full))
	if got != "type=printer|model=ACME Laser 42|vendor=ACME" || err != nil {
		t.Errorf("%q, %v", got, err)
	}
	_, body, _ := strings.Cut(sent, "\r\n\r\n")
	// Operation 0x000b, Get-Printer-Attributes, and no other.
	if !strings.HasPrefix(sent, "POST /ipp/print HTTP/1.1\r\n") || !strings.HasPrefix(body, "\x01\x01\x00\x0b") || strings.Count(sent, "POST") != 1 {
		t.Errorf("sent %q", sent)
	}
	for name, answer := range map[string]string{
		"shared by a computer": overHTTP("CUPS/2.4 IPP/2.1", full),
		"refused":              overHTTP("ACME", ippAnswer(0x0406)),
		"web page":             "HTTP/1.1 404 Not Found\r\n\r\n",
	} {
		if got, _, err := play("ipp", answer); got != "" || err != nil {
			t.Errorf("%s: %q, %v", name, got, err)
		}
	}
	for i := range len(full) {
		if got, _, err := play("ipp", overHTTP("ACME", full[:i])); got != "" || err == nil {
			t.Fatalf("truncated to %d bytes: %q", i, got)
		}
	}
}

// smbAnswer builds the message of a server.
func smbAnswer(command uint16, status uint32, body []byte) string {
	b := make([]byte, 4+smbHeader)
	binary.BigEndian.PutUint32(b, uint32(smbHeader+len(body)))
	copy(b[4:], "\xfeSMB")
	binary.LittleEndian.PutUint32(b[12:], status)
	binary.LittleEndian.PutUint16(b[16:], command)
	return string(append(b, body...))
}

func challenge(build uint16, pairs ...string) []byte {
	var info []byte
	for i, text := range pairs { // 1: machine, 2: domain
		value := utf16.Encode([]rune(text))
		info = binary.LittleEndian.AppendUint16(info, uint16(i+1))
		info = binary.LittleEndian.AppendUint16(info, uint16(2*len(value)))
		for _, v := range value {
			info = binary.LittleEndian.AppendUint16(info, v)
		}
	}
	info = append(info, 0, 0, 0, 0)
	b := make([]byte, 56)
	copy(b, ntlmSignature)
	binary.LittleEndian.PutUint32(b[8:], ntlmChallenge)
	binary.LittleEndian.PutUint32(b[20:], ntlmUnicode|ntlmVersion)
	binary.LittleEndian.PutUint16(b[40:], uint16(len(info)))
	binary.LittleEndian.PutUint32(b[44:], 56)
	b[48] = 10
	binary.LittleEndian.PutUint16(b[50:], build)
	return append([]byte("spnego"), append(b, info...)...)
}

func TestSMB(t *testing.T) {
	hello := smbAnswer(smbNegotiate, 0, make([]byte, 64))
	full := hello + smbAnswer(smbSessionSetup, smbMoreNeeded, challenge(22631, "PC-TEST", "DOMAIN-SECRET"))
	got, sent, err := play("smb", full)
	if got != "name=PC-TEST|smb_build=10.0.22631" || err != nil {
		t.Errorf("%q, %v", got, err)
	}

	// Exactly two requests, and never the message that authenticates.
	var commands []uint16
	rest := []byte(sent)
	for len(rest) > 0 {
		n := int(binary.BigEndian.Uint32(rest))
		message := rest[4 : 4+n]
		commands = append(commands, binary.LittleEndian.Uint16(message[12:]))
		if i := bytes.Index(message, ntlmSignature); i >= 0 && message[i+8] != 1 {
			t.Errorf("NTLM message of type %d sent", message[i+8])
		}
		rest = rest[4+n:]
	}
	if fmt.Sprint(commands) != "[0 1]" || strings.Count(sent, string(ntlmSignature)) != 1 {
		t.Errorf("commands %v", commands)
	}
	// The lengths of the wrapping must match, or Windows refuses it.
	setup := smbSetupBody()
	offset, size := int(binary.LittleEndian.Uint16(setup[12:]))-smbHeader, int(binary.LittleEndian.Uint16(setup[14:]))
	token := setup[offset:]
	if len(token) != size || token[0] != 0x60 || int(token[1]) != size-2 || !bytes.HasSuffix(token, append([]byte{0x04, 40}, token[size-40:]...)) {
		t.Errorf("token %x", token)
	}

	if got, _, err := play("smb", hello+smbAnswer(smbSessionSetup, smbMoreNeeded, challenge(0, "NAS"))); got != "name=NAS" || err != nil {
		t.Errorf("samba: %q, %v", got, err)
	}
	if got, sent, err := play("smb", smbAnswer(smbNegotiate, 0xc00000bb, nil)); got != "" || err != nil || strings.Contains(sent, string(ntlmSignature)) {
		t.Errorf("refused version: %q, %v", got, err)
	}
	if got, _, err := play("smb", hello+smbAnswer(smbSessionSetup, 0xc0000022, nil)); got != "" || err != nil {
		t.Errorf("refused session: %q, %v", got, err)
	}
	for i := range len(full) {
		if got, _, err := play("smb", full[:i]); got != "" || err == nil {
			t.Fatalf("truncated to %d bytes: %q", i, got)
		}
	}
}

func TestRDP(t *testing.T) {
	confirm := func(kind, selected byte) string {
		return string([]byte{3, 0, 0, 19, 14, 0xd0, 0, 0, 0, 0, 0, kind, 0, 8, 0, selected, 0, 0, 0})
	}
	for answer, want := range map[string]string{
		confirm(2, 2): "rdp_security=nla",
		confirm(2, 1): "rdp_security=tls",
		confirm(3, 5): "rdp_security=refused",
		string([]byte{3, 0, 0, 11, 6, 0xd0, 0, 0, 0, 0, 0}): "rdp_security=standard",
	} {
		got, sent, err := play("rdp", answer)
		if got != want || sent != string(rdpRequest) || err != nil {
			t.Errorf("%x: %q, %v", answer, got, err)
		}
		for i := range len(answer) {
			if got, _, err := play("rdp", answer[:i]); got != "" || err == nil {
				t.Errorf("truncated to %d bytes: %q", i, got)
			}
		}
	}
	if _, _, err := play("rdp", "HTTP/1.1 400 Bad Request\r\n\r\n"); err == nil {
		t.Error("another protocol accepted")
	}
}

// fuzz checks that any answer gives valid attributes or an error.
func fuzz(f *testing.F, protocol string, seeds ...string) {
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, answer string) {
		list, err := protocols[protocol].read(&script{Reader: strings.NewReader(answer)}, deviceIP)
		if err != nil && len(list) > 0 {
			t.Error("attributes with an error")
		}
		for _, a := range list {
			if !inventory.ValidText(a.Value) || len(a.Value) > maxText {
				t.Errorf("invalid %s: %q", a.Name, a.Value)
			}
		}
	})
}

func FuzzSSH(f *testing.F) { fuzz(f, "ssh", "SSH-2.0-a\r\n") }
func FuzzHTTP(f *testing.F) {
	fuzz(f, "http", "HTTP/1.1 200 OK\r\nServer: a;b\r\n\r\n<title>x</title>")
}
func FuzzIPP(f *testing.F) {
	fuzz(f, "ipp", overHTTP("a", ippAnswer(0, "printer-make-and-model", "x", "printer-device-id", "MFG:a;")))
}
func FuzzSMB(f *testing.F) {
	fuzz(f, "smb", smbAnswer(0, 0, nil)+smbAnswer(1, smbMoreNeeded, challenge(22631, "a", "b")))
}
func FuzzRDP(f *testing.F) {
	fuzz(f, "rdp", string([]byte{3, 0, 0, 19, 14, 0xd0, 0, 0, 0, 0, 0, 2, 0, 8, 0, 2, 0, 0, 0}))
}
