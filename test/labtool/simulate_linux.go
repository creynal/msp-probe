package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/sys/unix"
)

func pairs(list []string) (map[netip.Addr]string, error) {
	m := make(map[netip.Addr]string)
	for _, item := range list {
		key, value, _ := strings.Cut(item, "=")
		ip, err := netip.ParseAddr(key)
		if err != nil {
			return nil, err
		}
		m[ip] = value
	}
	return m, nil
}

// respond plays quiet hosts: they only speak when asked by ARP.
func respond(name string, list []string) error {
	hosts, err := pairs(list)
	if err != nil {
		return err
	}
	fd, err := open(name)
	if err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, "prêt")
	buffer := make([]byte, 2048)
	for {
		n, _, err := unix.Recvfrom(fd, buffer, 0)
		if errors.Is(err, unix.ENETDOWN) || errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return err
		}
		f := buffer[:n]
		if n < 42 || binary.BigEndian.Uint16(f[12:]) != 0x0806 || f[21] != 1 {
			continue
		}
		mac, err := net.ParseMAC(hosts[netip.AddrFrom4([4]byte(f[38:42]))])
		if err != nil {
			continue // not a simulated host
		}
		reply := append(bytes.Clone(f[6:12]), mac...)
		reply = append(append(reply, 8, 6, 0, 1, 8, 0, 6, 4, 0, 2), mac...)
		reply = append(append(reply, f[38:42]...), f[22:32]...)
		if _, err := unix.Write(fd, append(reply, make([]byte, 18)...)); err != nil {
			return err
		}
	}
}

func serveDNS(address string, list []string) error {
	names, err := pairs(list)
	if err != nil {
		return err
	}
	conn, err := net.ListenPacket("udp", net.JoinHostPort(address, "53"))
	if err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, "prêt")
	buffer := make([]byte, 512)
	for {
		n, from, err := conn.ReadFrom(buffer)
		if err != nil {
			return err
		}
		var m dnsmessage.Message
		if m.Unpack(buffer[:n]) != nil || len(m.Questions) != 1 {
			continue
		}
		m.Response, m.RCode = true, dnsmessage.RCodeNameError
		for ip, name := range names {
			q := m.Questions[0]
			if q.Name.String() == name+"." && q.Type == dnsmessage.TypeA {
				m.RCode = dnsmessage.RCodeSuccess
				m.Answers = []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 60},
					Body:   &dnsmessage.AResource{A: ip.As4()},
				}}
			}
			b := ip.As4()
			if m.Questions[0].Name.String() == fmt.Sprintf("%d.%d.%d.%d.in-addr.arpa.", b[3], b[2], b[1], b[0]) {
				m.RCode = dnsmessage.RCodeSuccess
				m.Answers = []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: m.Questions[0].Name, Class: dnsmessage.ClassINET, TTL: 60},
					Body:   &dnsmessage.PTRResource{PTR: dnsmessage.MustNewName(name + ".")},
				}}
			}
		}
		packet, err := m.Pack()
		if err != nil {
			return err
		}
		if _, err := conn.WriteTo(packet, from); err != nil {
			return err
		}
	}
}

// audit refuses any frame other than an ARP message about the segment or a
// DNS query to the server. It also requires a complete discovery.
func audit(path string, args []string) error {
	self, err1 := netip.ParseAddr(args[0])
	segment, err2 := netip.ParsePrefix(args[1])
	dns, err3 := netip.ParseAddr(args[3])
	limit, err4 := strconv.Atoi(args[4])
	if err := errors.Join(err1, err2, err3, err4); err != nil {
		return err
	}
	var exclusions []netip.Prefix
	for _, text := range strings.Split(args[2], ",") {
		p, err := netip.ParsePrefix(text)
		if err != nil {
			return err
		}
		exclusions = append(exclusions, p)
	}
	excluded := func(ip netip.Addr) bool {
		return slices.ContainsFunc(exclusions, func(p netip.Prefix) bool { return p.Contains(ip) })
	}

	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	targets := make(map[netip.Addr]int)
	var dates []time.Time
	queries, peak := 0, 0
	for lines := bufio.NewScanner(f); lines.Scan(); {
		date, text, _ := strings.Cut(lines.Text(), " ")
		at, err := time.Parse(time.RFC3339Nano, date)
		if err != nil {
			return err
		}
		frame, err := hex.DecodeString(text)
		if err != nil {
			return err
		}
		switch {
		case len(frame) >= 42 && binary.BigEndian.Uint16(frame[12:]) == 0x0806:
			target := netip.AddrFrom4([4]byte(frame[38:42]))
			if !segment.Contains(target) || excluded(target) || netip.AddrFrom4([4]byte(frame[28:32])) != self {
				return fmt.Errorf("ARP hors périmètre vers %s : %s", target, text)
			}
			if frame[21] == 1 {
				targets[target]++
				dates = append(dates, at)
				first := slices.IndexFunc(dates, func(d time.Time) bool { return at.Sub(d) < time.Second })
				peak = max(peak, len(dates)-first)
			}
		case len(frame) >= 42 && binary.BigEndian.Uint16(frame[12:]) == 0x0800 && frame[23] == 17 &&
			netip.AddrFrom4([4]byte(frame[30:34])) == dns && binary.BigEndian.Uint16(frame[36:]) == 53:
			queries++
		default:
			return fmt.Errorf("trame inattendue : %s", text)
		}
	}
	// One token in advance, and the address resolution of the kernel itself.
	if peak > limit+3 {
		return fmt.Errorf("%d requêtes ARP en une seconde, limite %d", peak, limit)
	}
	for ip := segment.Addr().Next(); segment.Contains(ip.Next()); ip = ip.Next() {
		if ip != self && !excluded(ip) && targets[ip] == 0 {
			return fmt.Errorf("%s jamais vérifiée", ip)
		}
	}
	if queries == 0 {
		return errors.New("aucune requête DNS")
	}
	fmt.Printf("%d adresses, %d requêtes ARP, %d au plus par seconde, %d requêtes DNS", len(targets), len(dates), peak, queries)
	return nil
}
