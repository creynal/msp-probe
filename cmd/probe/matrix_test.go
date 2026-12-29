package main

import (
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"database/sql"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/gosnmp/gosnmp"

	"github.com/creynal/msp-probe/internal/capture"
	"github.com/creynal/msp-probe/internal/collect"
	"github.com/creynal/msp-probe/internal/config"
	"github.com/creynal/msp-probe/internal/directory"
	"github.com/creynal/msp-probe/internal/health"
	"github.com/creynal/msp-probe/internal/inventory"
	"github.com/creynal/msp-probe/internal/snmp"
	"github.com/creynal/msp-probe/internal/store"
)

// real is what a device of the reference site is, whatever can be known.
type real struct{ kind, os string }

var truth = map[string]real{
	"00:11:22:00:00:01": {"router", ""},
	"00:11:22:00:00:0a": {"workstation", "Windows"}, // its firewall blocks ICMP
	"00:11:22:00:00:0b": {"printer", ""},            // fixed address
	"00:11:22:00:00:0c": {"ip_phone", ""},
	"02:11:22:00:00:05": {"smartphone", "Android"},
	"00:11:22:00:00:0d": {"workstation", "macOS"},
	"00:11:22:00:00:0e": {"server", "Windows"}, // shares a printer
	"00:11:22:00:00:0f": {"camera", ""},        // only ARP
	"00:11:22:00:00:10": {"workstation", ""},   // only an answer to it was seen
	"00:11:22:00:00:20": {"switch", ""},        // says nothing by itself
	"00:11:22:00:00:42": {"camera", ""},        // same
}

// score counts what the final acceptance asks for.
type score struct{ visible, found, wrongTypes, unknownTypes, unknownNames, unknownOS, extra int }

// TestMatrix runs the reference site with and without a directory and an
// SNMP switch, then with a second segment. The sources answer with their
// real protocols on the loopback.
func TestMatrix(t *testing.T) {
	t.Parallel()
	var sites sync.WaitGroup // they mostly wait: not limited by the processors
	defer sites.Wait()
	for _, tt := range []struct {
		name                    string
		directory, snmp, second bool
		want                    score
	}{
		{"box seule", false, false, false, score{visible: 9, found: 9, unknownTypes: 5, unknownNames: 4, unknownOS: 1}},
		{"AD", true, false, false, score{visible: 9, found: 9, unknownTypes: 3, unknownNames: 4, extra: 1}},
		{"SNMP", false, true, false, score{visible: 11, found: 11, unknownTypes: 6, unknownNames: 5, unknownOS: 1}},
		{"AD et SNMP", true, true, false, score{visible: 11, found: 11, unknownTypes: 4, unknownNames: 5, extra: 1}},
		{"segmenté, AD et SNMP", true, true, true, score{visible: 20, found: 20, unknownTypes: 9, unknownNames: 9, unknownOS: 1, extra: 1}},
	} {
		sites.Go(func() {
			t.Run(tt.name, func(t *testing.T) {
				got := runSite(t, tt.directory, tt.snmp, tt.second)
				t.Logf("%s : %d visibles, %d détectés, %d types faux, inconnus : %d types, %d noms, %d systèmes ; %d connus par l'AD seul",
					tt.name, got.visible, got.found, got.wrongTypes, got.unknownTypes, got.unknownNames, got.unknownOS, got.extra)
				if got != tt.want {
					t.Errorf("got  %+v\nwant %+v", got, tt.want)
				}
			})
		})
	}
}

func runSite(t *testing.T, withDirectory, withSNMP, second bool) (result score) {
	s, err := store.Open(t.Context(), filepath.Join(t.TempDir(), "state"), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	log := slog.New(slog.DiscardHandler)
	known := func(ctx context.Context) (list []inventory.Location, err error) {
		err = s.Update(ctx, func(tx *sql.Tx) error { list, err = inventory.Locations(ctx, tx); return err })
		return list, err
	}
	states := make(map[string]health.Collector)
	listener := collect.Listener{
		Interfaces: []string{"eth0"}, RecentAfter: 15 * time.Minute, Now: time.Now, Log: log,
		Open: func(name string) (capture.Handle, error) {
			h := &quietHandle{replayHandle{frames: readFrames(t, filepath.Join(boxDir, "frames.txt")), closed: make(chan struct{})}}
			if name == "eth1" { // another VLAN, with the same names
				for i, f := range h.frames {
					f.frame = bytes.ReplaceAll(f.frame, []byte{0x11, 0x22, 0}, []byte{0x11, 0x33, 0})
					h.frames[i].frame = bytes.ReplaceAll(f.frame, []byte{192, 168, 1}, []byte{192, 168, 20})
				}
			}
			return h, nil
		},
		Write: func(ctx context.Context, b collect.Batch) error {
			for _, c := range b.Health.Collectors {
				states[c.Name] = c
			}
			return s.Update(ctx, func(tx *sql.Tx) error {
				return save(ctx, tx, config.Config{Mode: config.ModeLocal}, b, health.Storage{})
			})
		},
	}
	visible := make(map[string]real)
	for mac, r := range truth {
		if withSNMP || mac != "00:11:22:00:00:20" && mac != "00:11:22:00:00:42" {
			visible[mac] = r
		}
		if second && mac != "00:11:22:00:00:20" && mac != "00:11:22:00:00:42" {
			visible[strings.Replace(mac, "11:22", "11:33", 1)] = r
		}
	}
	if second {
		listener.Interfaces = append(listener.Interfaces, "eth1")
	}
	expected := []string{}
	if withDirectory {
		expected = append(expected, health.Directory)
		c := directory.Collector{Access: serveDirectory(t, "PC-COMPTA/Windows 11 Pro", "SRV/Windows Server 2022 Standard", "VIEUX-PC/Windows 7 Professionnel"),
			Every: time.Hour, Known: known, Now: time.Now, Log: log,
			Resolve: func(_ context.Context, name string, ipv6 bool) ([]netip.Addr, error) {
				ip := map[string]string{"pc-compta.corp.test": "192.168.1.50", "srv.corp.test": "192.168.1.10", "vieux-pc.corp.test": "192.168.1.70"}[strings.ToLower(strings.TrimSuffix(name, "."))]
				if ip == "" || ipv6 {
					return nil, nil
				}
				return []netip.Addr{netip.MustParseAddr(ip)}, nil
			}}
		listener.Tasks = append(listener.Tasks, c.Run)
	}
	if withSNMP {
		expected = append(expected, health.SNMPPrefix+"sw")
		community := filepath.Join(t.TempDir(), "community")
		if err := os.WriteFile(community, []byte("synthetic"), 0o600); err != nil {
			t.Fatal(err)
		}
		c := snmp.Collector{Known: known, RecentAfter: 15 * time.Minute, Now: time.Now, Log: log,
			Local: func(snmp.Target) bool { return true }, Excluded: func(netip.Addr) bool { return false },
			Targets: []snmp.Target{{Name: "sw", Address: serveSwitch(t), Version: snmp.Version2c, CommunityFile: community, Tables: true, Every: 15 * time.Second}}}
		listener.Tasks = append(listener.Tasks, c.Run)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute) // the collectors wait 30 s
	defer cancel()
	if err := listener.Run(ctx); err != nil {
		t.Fatal(err)
	}
	for _, name := range expected {
		if c := states[name]; c.State != health.Healthy {
			t.Errorf("%s: %+v", name, c)
		}
	}

	var devices []inventory.Device
	if err := s.Update(t.Context(), func(tx *sql.Tx) (err error) {
		devices, err = inventory.Read(t.Context(), tx, inventory.Freshness{Now: time.Now(), RecentAfter: 15 * time.Minute})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	result.visible = len(visible)
	for _, d := range devices {
		if len(d.Interfaces) == 0 {
			result.extra++
			if d.State != inventory.StateExternal {
				t.Errorf("only in the directory, but %s", d.State)
			}
			continue
		}
		r, ok := visible[d.Interfaces[0].MAC]
		if !ok || len(d.Interfaces) != 1 {
			t.Errorf("unexpected device %+v", d.Interfaces)
			continue
		}
		delete(visible, d.Interfaces[0].MAC) // a duplicate is unexpected
		result.found++
		os := d.Attributes[inventory.AttrOS].Value
		switch {
		case d.Type == inventory.TypeUnknown:
			result.unknownTypes++
		case d.Type != r.kind:
			result.wrongTypes++
			t.Errorf("%s: %s instead of %s", d.Interfaces[0].MAC, d.Type, r.kind)
		}
		if d.Attributes[inventory.AttrName].Value == "" {
			result.unknownNames++
		}
		switch {
		case r.os != "" && os == "":
			result.unknownOS++
		case !strings.HasPrefix(os, r.os) || r.os == "" && os != "":
			t.Errorf("%s: system %q", d.Interfaces[0].MAC, os)
		}
	}
	for mac := range visible {
		t.Errorf("%s not found", mac)
	}
	return result
}

// serveDirectory is an LDAPS server that accepts any account and answers
// every search with the same computers, given as name/system.
func serveDirectory(t *testing.T, computers ...string) directory.Access {
	t.Helper()
	certificate := httptest.NewUnstartedServer(nil) // only for its certificate, valid for example.com
	certificate.StartTLS()
	defer certificate.Close()
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: certificate.TLS.Certificates})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	octets := func(s string) *ber.Packet {
		return ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, s, "")
	}
	message := func(id any, tag ber.Tag, children ...*ber.Packet) []byte {
		op := ber.Encode(ber.ClassApplication, ber.TypeConstructed, tag, nil, "")
		for _, c := range children {
			op.AppendChild(c)
		}
		p := ber.NewSequence("")
		p.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, id, ""))
		p.AppendChild(op)
		return p.Bytes()
	}
	success := func() []*ber.Packet {
		return []*ber.Packet{ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, 0, ""), octets(""), octets("")}
	}
	serve := func(conn net.Conn) {
		defer conn.Close()
		for {
			p, err := ber.ReadPacket(conn)
			if err != nil || len(p.Children) < 2 {
				return
			}
			id := p.Children[0].Value
			switch p.Children[1].Tag {
			case 0:
				conn.Write(message(id, 1, success()...))
			case 3:
				for i, c := range computers {
					name, system, _ := strings.Cut(c, "/")
					list := ber.NewSequence("")
					for _, a := range [][2]string{{"objectGUID", fmt.Sprintf("GUID-%011d", i)}, {"dNSHostName", name + ".corp.test"},
						{"operatingSystem", system}, {"operatingSystemVersion", "10.0 (20348)"}, {"userAccountControl", "4096"}} {
						values := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSet, nil, "")
						values.AppendChild(octets(a[1]))
						one := ber.NewSequence("")
						one.AppendChild(octets(a[0]))
						one.AppendChild(values)
						list.AppendChild(one)
					}
					conn.Write(message(id, 4, octets("CN=x,DC=corp,DC=test"), list))
				}
				conn.Write(message(id, 5, success()...))
			default:
				return
			}
		}
	}
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go serve(conn)
		}
	}()
	dir := t.TempDir()
	a := directory.Access{Server: "example.com", Address: netip.MustParseAddrPort(l.Addr().String()), BaseDN: "DC=corp,DC=test", User: "probe@corp.test",
		CAFile: filepath.Join(dir, "ca.pem"), PasswordFile: filepath.Join(dir, "password")}
	authority := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Certificate().Raw})
	if err := errors.Join(os.WriteFile(a.CAFile, authority, 0o644), os.WriteFile(a.PasswordFile, []byte("synthetic"), 0o600)); err != nil {
		t.Fatal(err)
	}
	return a
}

// serveSwitch is an SNMPv2c switch that knows the phone, the printer and a
// silent camera.
func serveSwitch(t *testing.T) netip.AddrPort {
	t.Helper()
	const system, ports, names, entity = ".1.3.6.1.2.1.1.", ".1.3.6.1.2.1.2.2.1.", ".1.3.6.1.2.1.31.1.1.1.", ".1.3.6.1.2.1.47.1.1.1.1."
	objects := make(map[string]gosnmp.SnmpPDU)
	set := func(oid string, kind gosnmp.Asn1BER, value any) {
		objects[oid] = gosnmp.SnmpPDU{Name: oid, Type: kind, Value: value}
	}
	set(system+"1.0", gosnmp.OctetString, "Synthetic Switch")
	set(system+"2.0", gosnmp.ObjectIdentifier, ".1.3.6.1.4.1.9.1.1208")
	set(system+"3.0", gosnmp.TimeTicks, uint32(360000))
	set(system+"5.0", gosnmp.OctetString, "sw-accueil")
	set(system+"7.0", gosnmp.Integer, 2)
	set(".1.3.6.1.2.1.17.1.1.0", gosnmp.OctetString, "\x00\x11\x22\x00\x00\x20")
	set(entity+"5.1", gosnmp.Integer, 3)
	set(entity+"12.1", gosnmp.OctetString, "Synthetic")
	set(entity+"13.1", gosnmp.OctetString, "SW-24")
	for i, last := range []int{0x0b, 0x0c, 0x42} {
		n := strconv.Itoa(i + 1)
		set(ports+"2."+n, gosnmp.OctetString, "Port "+n)
		set(ports+"3."+n, gosnmp.Integer, 6)
		set(ports+"5."+n, gosnmp.Gauge32, uint32(1e9))
		set(ports+"6."+n, gosnmp.OctetString, "\x00\x11\x22\x00\x00\x20")
		set(ports+"8."+n, gosnmp.Integer, 1)
		for _, column := range []string{"10.", "13.", "14.", "16.", "19.", "20."} {
			set(ports+column+n, gosnmp.Counter32, uint32(7))
		}
		set(names+"1."+n, gosnmp.OctetString, "Gi0/"+n)
		set(".1.3.6.1.2.1.17.1.4.1.2."+n, gosnmp.Integer, i+1)
		set(fmt.Sprintf(".1.3.6.1.2.1.17.4.3.1.2.0.17.34.0.0.%d", last), gosnmp.Integer, i+1)
	}
	order := make([]string, 0, len(objects))
	for oid := range objects {
		order = append(order, oid)
	}
	compare := func(x, y string) int {
		return slices.CompareFunc(strings.Split(x[1:], "."), strings.Split(y[1:], "."), func(a, b string) int {
			i, _ := strconv.Atoi(a)
			j, _ := strconv.Atoi(b)
			return cmp.Compare(i, j)
		})
	}
	slices.SortFunc(order, compare)
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	go func() {
		decoder := &gosnmp.GoSNMP{Version: gosnmp.Version2c, MaxOids: 1000}
		buffer := make([]byte, 65536)
		for {
			n, from, err := conn.ReadFrom(buffer)
			if err != nil {
				return
			}
			q, err := decoder.SnmpDecodePacket(slices.Clone(buffer[:n]))
			if err != nil {
				continue
			}
			r := &gosnmp.SnmpPacket{Version: q.Version, Community: q.Community, RequestID: q.RequestID, PDUType: gosnmp.GetResponse}
			rounds := 1
			if q.PDUType == gosnmp.GetBulkRequest {
				rounds = int(q.MaxRepetitions)
			}
			for range rounds {
				for i, v := range q.Variables {
					answer := gosnmp.SnmpPDU{Name: v.Name, Type: gosnmp.NoSuchObject}
					at, exact := slices.BinarySearchFunc(order, v.Name, compare)
					if q.PDUType == gosnmp.GetBulkRequest {
						answer.Type = gosnmp.EndOfMibView
						if exact {
							at++
						}
						exact = at < len(order)
					}
					if exact {
						answer = objects[order[at]]
						q.Variables[i].Name = order[at]
					}
					r.Variables = append(r.Variables, answer)
				}
			}
			if data, err := r.MarshalMsg(); err == nil {
				conn.WriteTo(data, from)
			}
		}
	}()
	return netip.MustParseAddrPort(conn.LocalAddr().String())
}
