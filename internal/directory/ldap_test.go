package directory

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/creynal/msp-probe/internal/health"
)

const (
	account  = "probe@corp.test"
	password = "synthetic pass "
	base     = "DC=corp,DC=test"
	server   = "dc1.corp.test"
)

// fakeDirectory is an LDAPS server that only knows binds and paged searches.
type fakeDirectory struct {
	Access
	computers []map[string]string
	page      func(w io.Writer, id int64, page int) bool // replaces the answer to a search

	mu       sync.Mutex
	requests []string // kinds of what was received
	filters  []string
}

func authority(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "authority"}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, c, c, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, err = x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c, key
}

func newDirectory(t *testing.T, n int) *fakeDirectory {
	t.Helper()
	ca, key := authority(t)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: server}, DNSNames: []string{server},
		NotBefore: ca.NotBefore, NotAfter: ca.NotAfter, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, leaf, ca, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	dir := t.TempDir()
	d := &fakeDirectory{Access: Access{Server: server, Address: netip.MustParseAddrPort(l.Addr().String()), BaseDN: base, User: account,
		CAFile: filepath.Join(dir, "ca.pem"), PasswordFile: filepath.Join(dir, "password")}}
	write(t, d.CAFile, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw})), 0o644)
	write(t, d.PasswordFile, password+"\r\n", 0o600)
	for i := range n {
		d.computers = append(d.computers, map[string]string{
			"objectGUID": fmt.Sprintf("GUID-%011d", i), "dNSHostName": fmt.Sprintf("PC-%d.corp.test", i),
			"operatingSystem": "Windows 11 Pro", "operatingSystemVersion": "10.0 (26100)", "userAccountControl": "4096",
		})
	}
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go d.serve(conn)
		}
	}()
	return d
}

func write(t *testing.T, path, text string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte(text), mode); err != nil {
		t.Fatal(err)
	}
}

func envelope(id int64, children ...*ber.Packet) []byte {
	p := ber.NewSequence("")
	p.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, id, ""))
	for _, c := range children {
		p.AppendChild(c)
	}
	return p.Bytes()
}

func octets(s string) *ber.Packet {
	return ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, s, "")
}

// result is the end of an operation: bind 1, search 5.
func result(id int64, operation ber.Tag, code int64, cookie string) []byte {
	op := ber.Encode(ber.ClassApplication, ber.TypeConstructed, operation, nil, "")
	op.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, code, ""))
	op.AppendChild(octets(""))
	op.AppendChild(octets("80090308: LdapErr: internal detail, data 52e"))
	if operation != 5 || code != 0 {
		return envelope(id, op)
	}
	value := ber.NewSequence("")
	value.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, 0, ""))
	value.AppendChild(octets(cookie))
	control := ber.NewSequence("")
	control.AppendChild(octets("1.2.840.113556.1.4.319"))
	control.AppendChild(octets(string(value.Bytes())))
	controls := ber.Encode(ber.ClassContext, ber.TypeConstructed, 0, nil, "")
	controls.AppendChild(control)
	return envelope(id, op, controls)
}

func entry(id int64, attributes map[string]string) []byte {
	op := ber.Encode(ber.ClassApplication, ber.TypeConstructed, 4, nil, "")
	op.AppendChild(octets("CN=x," + base))
	list := ber.NewSequence("")
	for name, value := range attributes {
		values := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSet, nil, "")
		values.AppendChild(octets(value))
		a := ber.NewSequence("")
		a.AppendChild(octets(name))
		a.AppendChild(values)
		list.AppendChild(a)
	}
	op.AppendChild(list)
	return envelope(id, op)
}

// reference sends the client to another server.
func reference(id int64, url string) []byte {
	op := ber.Encode(ber.ClassApplication, ber.TypeConstructed, 19, nil, "")
	op.AppendChild(octets(url))
	return envelope(id, op)
}

func (d *fakeDirectory) serve(conn net.Conn) {
	defer conn.Close()
	bound, page := false, 0
	for {
		p, err := ber.ReadPacket(conn)
		if err != nil || len(p.Children) < 2 {
			return
		}
		id, op := p.Children[0].Value.(int64), p.Children[1]
		d.mu.Lock()
		d.requests = append(d.requests, fmt.Sprint(op.Tag))
		d.mu.Unlock()
		switch op.Tag {
		case 0:
			code := int64(49)
			if op.Children[1].Value == account && op.Children[2].Data.String() == password {
				code, bound = 0, true
			}
			conn.Write(result(id, 1, code, ""))
		case 3:
			if !bound {
				return
			}
			if d.page != nil {
				if !d.page(conn, id, page) {
					return
				}
				page++
				continue
			}
			if op.Children[0].Value != base {
				conn.Write(result(id, 5, 32, ""))
				continue
			}
			// The next page is only given for the cookie of the previous one.
			if page > 0 && !strings.Contains(string(p.Bytes()), fmt.Sprint("page", page)) {
				conn.Write(result(id, 5, 53, ""))
				continue
			}
			from := page * pageSize
			to := min(len(d.computers), from+pageSize)
			var out []byte
			for _, c := range d.computers[from:to] {
				out = append(out, entry(id, c)...)
			}
			out = append(out, reference(id, "ldap://other.corp.test/"+base)...)
			cookie := ""
			if page++; to < len(d.computers) {
				cookie = fmt.Sprint("page", page)
			}
			conn.Write(append(out, result(id, 5, 0, cookie)...))
		default:
			return
		}
	}
}

func (d *fakeDirectory) query(t *testing.T) ([]Computer, error) {
	t.Helper()
	c, err := d.load()
	if err != nil {
		return nil, err
	}
	return d.read(t.Context(), c)
}

func (d *fakeDirectory) received() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.requests)
}

func TestReadPages(t *testing.T) {
	d := newDirectory(t, 1203)
	d.computers[0]["userAccountControl"] = "532480" // domain controller
	d.computers[1]["dNSHostName"] = ""              // never joined
	d.computers[2]["dNSHostName"] = "a\x1b[2J.corp.test"
	list, err := d.query(t)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1201 || !list[0].Controller || list[1].Controller {
		t.Fatalf("%d computers, first %+v", len(list), list[0])
	}
	// "GUID-00000000003" in the mixed order of Active Directory.
	want := Computer{GUID: "44495547-302d-3030-3030-303030303033", Name: "PC-3.corp.test", OS: "Windows 11 Pro", OSVersion: "10.0 (26100)"}
	if list[1] != want {
		t.Errorf("got  %+v\nwant %+v", list[1], want)
	}
	// One bind and three searches: nothing written, no referral followed.
	if got := strings.Join(d.received(), " "); got != "0 3 3 3" {
		t.Errorf("requests %s", got)
	}
}

func TestReadFailures(t *testing.T) {
	other, _ := authority(t)
	foreign := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: other.Raw}))
	for _, tt := range []struct {
		name   string
		change func(*fakeDirectory)
		state  health.State
		code   string
		cause  string
		count  int
		silent bool // nothing may reach the server, not even the account
	}{
		{"wrong password", func(d *fakeDirectory) { write(t, d.PasswordFile, "wrong", 0o600) }, health.Denied, health.CauseCredentials, "account or password refused", 0, false},
		{"password for all", func(d *fakeDirectory) { os.Chmod(d.PasswordFile, 0o644) }, health.Denied, health.CauseFile, "0600", 0, true},
		{"empty password", func(d *fakeDirectory) { write(t, d.PasswordFile, "\n", 0o600) }, health.Denied, health.CauseFile, "a single line", 0, true},
		{"two lines", func(d *fakeDirectory) { write(t, d.PasswordFile, "wrong\nline", 0o600) }, health.Denied, health.CauseFile, "a single line", 0, true},
		{"unknown authority", func(d *fakeDirectory) { write(t, d.CAFile, foreign, 0o644) }, health.Unreachable, health.CauseCertificate, "certificate refused", 0, true},
		{"system authorities", func(d *fakeDirectory) { d.CAFile = "" }, health.Unreachable, health.CauseCertificate, "certificate refused", 0, true},
		{"unreadable authority", func(d *fakeDirectory) { write(t, d.CAFile, "x", 0o644) }, health.Unreachable, health.CauseFile, "CA certificate", 0, true},
		{"other name", func(d *fakeDirectory) { d.Server = "dc2.corp.test" }, health.Unreachable, health.CauseCertificate, "certificate refused", 0, true},
		{"server down", func(d *fakeDirectory) { d.Address = netip.MustParseAddrPort("127.0.0.1:1") }, health.Unreachable, health.CauseRefused, "cannot connect", 0, true},
		{"unknown base", func(d *fakeDirectory) { d.BaseDN = "DC=other" }, health.Partial, health.CauseNotFound, "base_dn not found", 0, false},
		{"empty base", func(d *fakeDirectory) { d.computers = nil }, health.Partial, health.CauseEmpty, "no readable computer", 0, false},
		{"reading refused", func(d *fakeDirectory) {
			d.page = func(w io.Writer, id int64, _ int) bool { w.Write(result(id, 5, 50, "")); return true }
		}, health.Denied, health.CausePermission, "read access", 0, false},
		{"interrupted", func(d *fakeDirectory) {
			d.page = func(w io.Writer, id int64, page int) bool {
				w.Write(append(entry(id, d.computers[0]), result(id, 5, 0, "next")...))
				return page == 0
			}
		}, health.Unreachable, "", "exchange interrupted", 2, false},
		{"endless pages", func(d *fakeDirectory) {
			d.page = func(w io.Writer, id int64, page int) bool { w.Write(result(id, 5, 0, "same")); return true }
		}, health.Partial, health.CauseProtocol, "endless", 0, false},
		{"oversized entry", func(d *fakeDirectory) {
			d.page = func(w io.Writer, id int64, _ int) bool {
				w.Write(entry(id, map[string]string{"dNSHostName": strings.Repeat("a", maxMessage)}))
				return true
			}
		}, health.Unreachable, "", "exchange interrupted", 0, false},
		{"garbage", func(d *fakeDirectory) {
			d.page = func(w io.Writer, _ int64, _ int) bool { io.WriteString(w, "\x30\x84\xff\xff\xff\xff"); return false }
		}, health.Unreachable, "", "exchange interrupted", 0, false},
		{"too many", func(d *fakeDirectory) {
			for len(d.computers) <= maxComputers {
				d.computers = append(d.computers, d.computers...)
			}
		}, health.Partial, health.CauseLimit, "base_dn", maxComputers, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			d := newDirectory(t, 3)
			tt.change(d)
			list, err := d.query(t)
			f, ok := err.(failure)
			if !ok || f.state != tt.state || tt.code != "" && f.code != tt.code || !strings.Contains(f.text, tt.cause) || len(list) != tt.count {
				t.Errorf("%d computers, %#v", len(list), err)
			}
			if err != nil && (strings.Contains(err.Error(), "synthetic") || strings.Contains(err.Error(), "LdapErr")) {
				t.Errorf("the error says too much: %v", err)
			}
			if got := d.received(); tt.silent && len(got) > 0 {
				t.Errorf("requests %v", got)
			}
		})
	}
}

func TestReadStopsWithTheService(t *testing.T) {
	d := newDirectory(t, 1)
	reached := make(chan bool, 1)
	d.page = func(io.Writer, int64, int) bool { reached <- true; select {} }
	c, err := d.load()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	go func() { <-reached; cancel() }()
	start := time.Now()
	if _, err := d.read(ctx, c); err == nil || time.Since(start) > 5*time.Second {
		t.Errorf("%v after %v", err, time.Since(start))
	}
}
