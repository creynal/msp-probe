package measure

import (
	"context"
	"crypto/x509"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func anywhere(Link, netip.Addr) bool { return true }

func (p *Prober) try(t *testing.T, l Link) Result {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 300*ms)
	defer cancel()
	return p.Probe(ctx, l)
}

func check(t *testing.T, name string, got Result, outcome Outcome, cause string) {
	t.Helper()
	if got.Outcome != outcome || got.Cause != cause || (got.RTT > 0) != (outcome == Received) {
		t.Errorf("%s: %+v, want outcome %d and cause %q", name, got, outcome, cause)
	}
}

// nameServer answers A questions from a table; "" stays silent.
func nameServer(t *testing.T, answers map[string]string) string {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	go func() {
		buffer := make([]byte, 512)
		for {
			n, from, err := conn.ReadFrom(buffer)
			if err != nil {
				return
			}
			var m dnsmessage.Message
			if m.Unpack(buffer[:n]) != nil {
				continue
			}
			q := m.Questions[0]
			m.Response, m.Additionals = true, nil
			switch answer := answers[q.Name.String()]; answer {
			case "silent":
				continue
			case "nxdomain", "":
				m.RCode = dnsmessage.RCodeNameError
			case "servfail":
				m.RCode = dnsmessage.RCodeServerFailure
			case "refused":
				m.RCode = dnsmessage.RCodeRefused
			case "wrong id":
				m.ID++
			default:
				for _, text := range strings.Split(answer, ",") {
					if ip := netip.MustParseAddr(text); q.Type == dnsmessage.TypeA {
						m.Answers = append(m.Answers, dnsmessage.Resource{
							Header: dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 1},
							Body:   &dnsmessage.AResource{A: ip.As4()}})
					}
				}
			}
			packet, err := m.Pack()
			if err != nil {
				panic(err)
			}
			conn.WriteTo(packet, from)
		}
	}()
	return conn.LocalAddr().String()
}

func TestDNSProbe(t *testing.T) {
	server := nameServer(t, map[string]string{
		"ok.test.": "192.0.2.1", "broken.test.": "servfail", "refused.test.": "refused", "silent.test.": "silent", "forged.test.": "wrong id",
	})
	closed, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed.Close()
	p := &Prober{Allow: anywhere}
	link := func(target, query string) Link { return Link{Protocol: DNS, Target: target, Query: query} }
	check(t, "answer", p.try(t, link(server, "ok.test")), Received, "")
	check(t, "unknown name", p.try(t, link(server, "absent.test")), Failed, "nxdomain")
	check(t, "server failure", p.try(t, link(server, "broken.test")), Failed, "servfail")
	check(t, "refusal", p.try(t, link(server, "refused.test")), Failed, "dns_error")
	check(t, "silence", p.try(t, link(server, "silent.test")), Expired, CauseTimeout)
	check(t, "answer to another question", p.try(t, link(server, "forged.test")), Expired, CauseTimeout)
	if runtime.GOOS == "linux" {
		check(t, "closed port", p.try(t, link(closed.LocalAddr().String(), "ok.test")), Failed, CauseRefused)
		absent := link(server, "ok.test")
		absent.Interface = "absent0"
		check(t, "absent interface", p.try(t, absent), NotSent, CauseInterface)
	}
	p.Allow = func(Link, netip.Addr) bool { return false }
	check(t, "forbidden", p.try(t, link(server, "ok.test")), NotSent, CauseForbidden)
}

func TestHTTPSProbe(t *testing.T) {
	visited := make(chan string, 10)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, "/followed", http.StatusFound)
		case "/followed":
			visited <- r.URL.Path
		case "/503":
			w.WriteHeader(http.StatusServiceUnavailable)
		case "/slow":
			<-r.Context().Done()
		case "/huge":
			w.Header().Set("X-Filler", strings.Repeat("x", 100<<10))
		case "/endless":
			for r.Context().Err() == nil {
				if _, err := w.Write(make([]byte, 1<<16)); err != nil {
					return
				}
			}
		case "/hangup":
			panic(http.ErrAbortHandler)
		}
	})
	s := httptest.NewUnstartedServer(handler)
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	s.StartTLS()
	defer s.Close()
	plain := httptest.NewServer(handler)
	defer plain.Close()
	closed := httptest.NewTLSServer(handler)
	closed.Close()
	silent, err := net.Listen("tcp", "127.0.0.1:0") // accepts, never speaks
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()

	roots := x509.NewCertPool()
	roots.AddCert(s.Certificate())
	p := &Prober{Allow: anywhere, Roots: roots}
	link := func(target string) Link { return Link{Protocol: HTTPS, Target: target} }

	t.Setenv("HTTPS_PROXY", "http://192.0.2.1:3128") // must be ignored
	check(t, "answer", p.try(t, link(s.URL)), Received, "")
	check(t, "redirect", p.try(t, link(s.URL+"/redirect")), Received, "")
	check(t, "endless content", p.try(t, link(s.URL+"/endless")), Received, "")
	check(t, "status", p.try(t, link(s.URL+"/503")), Failed, "http_503")
	check(t, "slow", p.try(t, link(s.URL+"/slow")), Expired, CauseTimeout)
	check(t, "silent", p.try(t, link("https://"+silent.Addr().String())), Expired, CauseTimeout)
	check(t, "oversized headers", p.try(t, link(s.URL+"/huge")), Failed, CauseProtocol)
	check(t, "hang up", p.try(t, link(s.URL+"/hangup")), Failed, CauseProtocol)
	check(t, "closed port", p.try(t, link(closed.URL)), Failed, CauseRefused)
	check(t, "not TLS", p.try(t, link(strings.Replace(plain.URL, "http:", "https:", 1))), Failed, CauseTLS)
	check(t, "plain HTTP", p.try(t, link(plain.URL)), NotSent, CauseLocal)
	check(t, "unknown authority", (&Prober{Allow: anywhere, Roots: x509.NewCertPool()}).try(t, link(s.URL)), Failed, CauseCertificate)
	select {
	case <-visited:
		t.Error("redirect followed")
	default:
	}

	// Names are resolved, then checked like addresses.
	_, port, _ := net.SplitHostPort(s.Listener.Addr().String())
	server := nameServer(t, map[string]string{
		"example.com.": "127.0.0.1", "other.test.": "127.0.0.1", "both.test.": "192.0.2.9,127.0.0.1", "outside.test.": "192.0.2.9", "silent.test.": "silent",
	})
	p.Resolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "udp", server)
	}}
	p.Allow = func(_ Link, ip netip.Addr) bool { return ip.IsLoopback() }
	name := func(host string) Link { return link("https://" + host + ":" + port) }
	check(t, "name", p.try(t, name("example.com")), Received, "")
	check(t, "wrong name", p.try(t, name("other.test")), Failed, CauseCertificate)
	check(t, "second address allowed", p.try(t, name("both.test")), Failed, CauseCertificate)
	check(t, "forbidden address", p.try(t, name("outside.test")), NotSent, CauseForbidden)
	check(t, "unknown name", p.try(t, name("absent.test")), Failed, CauseResolution)
	check(t, "silent resolver", p.try(t, name("silent.test")), Failed, CauseResolution)
}

// rawPeer plays the raw socket: a real one needs a privilege, see the lab.
func rawPeer(t *testing.T, answer func(request []byte) [][]byte) net.Conn {
	t.Helper()
	near, far := net.Pipe()
	t.Cleanup(func() { near.Close(); far.Close() })
	near.SetDeadline(time.Now().Add(200 * ms))
	go func() {
		buffer := make([]byte, 1500)
		n, err := far.Read(buffer)
		if err != nil {
			return
		}
		for _, m := range answer(buffer[:n]) {
			if _, err := far.Write(m); err != nil {
				return
			}
		}
	}()
	return near
}

func TestEcho(t *testing.T) {
	header := append([]byte{0x46}, make([]byte, 23)...) // with options
	reply := func(request []byte, kind byte) []byte {
		m := append([]byte{}, request...)
		m[0] = kind
		return m
	}
	altered := func(request []byte, at int) []byte {
		m := reply(request, 0)
		m[at] ^= 1
		return append(header[:24:24], m...)
	}
	rtt, err := echo(rawPeer(t, func(r []byte) [][]byte {
		if checksum(r) != 0 || r[0] != 8 {
			t.Errorf("invalid request %x", r)
		}
		return [][]byte{
			{}, {0x45}, append([]byte{0x4f}, make([]byte, 30)...), // truncated
			append(header[:24:24], r...),                 // our own request
			altered(r, 5), altered(r, 7), altered(r, 39), // other programs
			append(header[:24:24], reply(r, 0)[:20]...),
			append(header[:24:24], reply(r, 0)...),
		}
	}), false)
	if err != nil || rtt <= 0 {
		t.Errorf("IPv4: %v, %v", rtt, err)
	}
	if rtt, err := echo(rawPeer(t, func(r []byte) [][]byte { return [][]byte{r, reply(r, 129)} }), true); err != nil || rtt <= 0 {
		t.Errorf("IPv6: %v, %v", rtt, err)
	}
	_, err = echo(rawPeer(t, func(r []byte) [][]byte { return [][]byte{altered(r, 4)} }), false)
	check(t, "no answer", classify(err), Expired, CauseTimeout)
}
