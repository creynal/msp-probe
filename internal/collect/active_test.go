package collect

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/creynal/msp-probe/internal/capture"
	"github.com/creynal/msp-probe/internal/health"
	"github.com/creynal/msp-probe/internal/inventory"
	"github.com/creynal/msp-probe/internal/measure"
)

// wireSim is a simulated segment recording what is sent.
type wireSim struct {
	mu   sync.Mutex
	sent []request
}

type request struct {
	at             time.Time
	name           string
	source, target netip.Addr
}

type simSender struct {
	*wireSim
	name string
}

func (s simSender) MAC() net.HardwareAddr { return net.HardwareAddr{0, 0x11, 0x22, 0, 0, 0xfe} }
func (s simSender) Close() error          { return nil }
func (s simSender) Send(f []byte) error {
	header := append(append(bytes.Repeat([]byte{0xff}, 6), s.MAC()...), 8, 6, 0, 1, 8, 0, 6, 4, 0, 1)
	header = append(header, s.MAC()...)
	if len(f) != 60 || !bytes.Equal(f[:28], header) {
		return fmt.Errorf("unexpected frame %x", f)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sent = append(s.sent, request{time.Now(), s.name, netip.AddrFrom4([4]byte(f[28:32])), netip.AddrFrom4([4]byte(f[38:42]))})
	return nil
}

func (w *wireSim) targets() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	var list []string
	for _, r := range w.sent {
		list = append(list, r.target.String())
	}
	return list
}

func networks(list ...string) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range list {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

func newVerifier(w *wireSim, log *bytes.Buffer) *Verifier {
	return &Verifier{
		Scope:          Scope{Interfaces: []string{"eth0"}, Segments: networks("192.168.1.0/24"), Exclusions: networks("192.168.1.250/32", "192.168.1.128/28")},
		DiscoveryEvery: 24 * time.Hour, PerSecond: 10,
		Known:     func(context.Context) ([]inventory.Location, error) { return nil, nil },
		Open:      func(name string) (capture.Sender, error) { return simSender{w, name}, nil },
		Addresses: func(string) ([]netip.Prefix, error) { return networks("fe80::2/64", "192.168.1.2/24"), nil },
		Now:       time.Now, Log: slog.New(slog.NewTextHandler(log, nil)),
	}
}

// testSink ignores the reports, tested through the listener.
type testSink func(inventory.Observation)

func (testSink) Measure(measure.Record)             {}
func (testSink) Sample(measure.Sample)              {}
func (testSink) Download(measure.Download)          {}
func (s testSink) Emit(o inventory.Observation)     { s(o) }
func (testSink) Report(string, health.State, error) {}

func runFor(t *testing.T, d time.Duration, run func(context.Context, Sink)) {
	ctx, cancel := context.WithTimeout(t.Context(), d)
	defer cancel()
	run(ctx, testSink(nil))
}

func TestDiscoveryStaysInScopeAndBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var w wireSim
		var log bytes.Buffer
		v := newVerifier(&w, &log)
		v.Discovery = networks("192.168.1.0/24")
		start := time.Now()
		runFor(t, 25*time.Hour, v.Run)

		// 254 hosts, minus this one and 17 exclusions, on two days.
		if len(w.sent) != 2*236 {
			t.Fatalf("%d requests, want 472", len(w.sent))
		}
		for i, r := range w.sent {
			if !v.allows(r.target) || r.target.As4()[3] == 0 || r.target.As4()[3] == 255 || r.target.As4()[3] == 2 {
				t.Fatalf("forbidden target %v", r.target)
			}
			if r.source != netip.MustParseAddr("192.168.1.2") || r.name != "eth0" {
				t.Fatalf("unexpected request %+v", r)
			}
			// A ticker holds at most one token in advance.
			if j := i - v.PerSecond - 1; j >= 0 && r.at.Sub(w.sent[j].at) < time.Second {
				t.Fatalf("more than %d requests in a second", v.PerSecond+1)
			}
		}
		if d := w.sent[0].at.Sub(start); d < startDelay {
			t.Errorf("first request after %v", d)
		}
		if log.Len() != 0 {
			t.Errorf("log = %s", &log)
		}
	})
}

func TestDiscoveryNeedsALocalAddress(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for name, own := range map[string][]netip.Prefix{
			"none": nil, "ipv6 only": networks("fe80::2/64"), "another segment": networks("192.168.2.2/24"),
		} {
			var w wireSim
			var log bytes.Buffer
			v := newVerifier(&w, &log)
			v.Discovery, v.DiscoveryEvery = networks("192.168.1.0/24"), time.Hour
			v.Addresses = func(string) ([]netip.Prefix, error) { return own, nil }
			runFor(t, 5*time.Hour, v.Run)
			if len(w.sent) != 0 {
				t.Errorf("%s: %d requests", name, len(w.sent))
			}
			if n := strings.Count(log.String(), "découverte incomplète"); n != 1 {
				t.Errorf("%s: %d warnings, want 1", name, n)
			}
		}
	})
}

// The addresses of known devices come from the network: hostile ones must
// not take the probe out of its scope.
func TestKnownDevicesAreCheckedInScope(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var w wireSim
		v := newVerifier(&w, new(bytes.Buffer))
		v.KnownEvery = 10 * time.Minute
		start := time.Now()
		at := func(ip string, quiet time.Duration, segment string) inventory.Location {
			return inventory.Location{Segment: segment, IP: netip.MustParseAddr(ip), LastSeen: start.Add(startDelay - quiet)}
		}
		v.Known = func(context.Context) ([]inventory.Location, error) {
			return []inventory.Location{
				at("192.168.1.10", time.Hour, "eth0"),
				at("192.168.1.11", 5*time.Minute, "eth0"),
				at("192.168.1.12", 4*time.Minute, "eth0"), // seen lately
				at("192.168.1.13", forgetAfter, "eth0"),   // left
				at("192.168.1.14", time.Hour, "eth1"),     // interface not observed any more
				at("192.168.1.2", time.Hour, "eth0"),      // this host
				at("192.168.1.250", time.Hour, "eth0"),    // excluded
				at("192.168.1.255", time.Hour, "eth0"),    // broadcast
				at("10.0.0.1", time.Hour, "eth0"),
				at("8.8.8.8", time.Hour, "eth0"),
				at("fe80::1", time.Hour, "eth0"),
			}, nil
		}
		runFor(t, startDelay+time.Minute, v.Run)
		if got := w.targets(); !slices.Equal(got, []string{"192.168.1.10", "192.168.1.11"}) {
			t.Errorf("targets = %v", got)
		}
	})
}

// safeBuffer is a log read while the collectors run.
type safeBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *safeBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *safeBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func TestResolver(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var log safeBuffer
		var mu sync.Mutex // protects the variables shared with the resolver
		var asked []string
		var down bool
		devices := []inventory.Location{}
		add := func(ips ...string) {
			for _, ip := range ips {
				devices = append(devices, inventory.Location{Segment: "eth0", IP: netip.MustParseAddr(ip), MAC: "00:11:22:00:00:01", LastSeen: time.Now()})
			}
		}
		r := &Resolver{
			Scope: Scope{Segments: networks("192.168.1.0/24", "fd00::/64"), Exclusions: networks("192.168.1.250/32")},
			Every: 24 * time.Hour, Now: time.Now, Log: slog.New(slog.NewTextHandler(&log, nil)),
			Known: func(context.Context) ([]inventory.Location, error) {
				mu.Lock()
				defer mu.Unlock()
				return slices.Clone(devices), nil
			},
			Lookup: func(ctx context.Context, ip netip.Addr) (string, error) {
				mu.Lock()
				asked = append(asked, ip.String())
				failing := down
				mu.Unlock()
				if failing {
					time.Sleep(dnsAttempts * dnsTimeout)
					return "", errors.New("timeout")
				}
				if ip == netip.MustParseAddr("192.168.1.10") {
					return "pc.lan", nil
				}
				return "", nil
			},
		}
		var names []inventory.Observation
		// after lets time pass, then checks while the resolver is held.
		after := func(d time.Duration, check func()) {
			time.Sleep(d)
			synctest.Wait()
			mu.Lock()
			defer mu.Unlock()
			check()
		}
		add("192.168.1.10", "192.168.1.11", "fd00::1", "192.168.1.250", "8.8.8.8", "10.0.0.1")
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() {
			r.Run(ctx, testSink(func(o inventory.Observation) { mu.Lock(); names = append(names, o); mu.Unlock() }))
			close(done)
		}()

		after(10*time.Minute, func() {
			if want := []string{"192.168.1.10", "192.168.1.11", "fd00::1"}; !slices.Equal(asked, want) {
				t.Errorf("asked %v, want each once: %v", asked, want)
			}
			if len(names) != 1 || names[0].Kind != inventory.Documentary || names[0].Validate() != nil ||
				names[0].Attributes[0].Value != "pc.lan" || names[0].Attributes[0].Confidence != inventory.Low {
				t.Errorf("names = %+v", names)
			}
			asked, down = nil, true
			add("192.168.1.20", "192.168.1.21", "192.168.1.22", "192.168.1.23", "192.168.1.24")
		})
		// Outage: three questions at most per period, reported once.
		after(4*time.Minute, func() {
			if len(asked) != 3 {
				t.Errorf("%d questions during the outage, want 3", len(asked))
			}
		})
		after(20*time.Minute, func() { // the last two, then nothing to ask
			if n := strings.Count(log.String(), "incomplète"); len(asked) != 5 || n != 1 || strings.Contains(log.String(), "rétablie") {
				t.Errorf("%d questions, log = %s", len(asked), log.String())
			}
			down = false
		})
		after(time.Hour, func() {
			if len(asked) != 10 || !strings.Contains(log.String(), "rétablie") {
				t.Errorf("%d questions, log = %s", len(asked), log.String())
			}
		})
		cancel()
		<-done
	})
}

// dnsStub answers each query with the packets built by reply.
func dnsStub(t *testing.T, reply func(q dnsmessage.Message) [][]byte) DNSServer {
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
			var q dnsmessage.Message
			if q.Unpack(buffer[:n]) == nil {
				for _, packet := range reply(q) {
					conn.WriteTo(packet, from)
				}
			}
		}
	}()
	return DNSServer(conn.LocalAddr().(*net.UDPAddr).AddrPort())
}

func answer(q dnsmessage.Message, code dnsmessage.RCode, names ...string) []byte {
	q.Response, q.RCode = true, code
	for _, name := range names {
		q.Answers = append(q.Answers, dnsmessage.Resource{
			Header: dnsmessage.ResourceHeader{Name: q.Questions[0].Name, Class: dnsmessage.ClassINET},
			Body:   &dnsmessage.PTRResource{PTR: dnsmessage.MustNewName(name)},
		})
	}
	b, err := q.Pack()
	if err != nil {
		panic(err)
	}
	return b
}

func TestDNSLookup(t *testing.T) {
	ip := netip.MustParseAddr("192.168.1.10")
	for _, tt := range []struct {
		name  string
		reply func(dnsmessage.Message) [][]byte
		want  string
		fails bool
	}{
		{"name", func(q dnsmessage.Message) [][]byte { return [][]byte{answer(q, 0, "pc.lan.")} }, "pc.lan", false},
		{"unknown address", func(q dnsmessage.Message) [][]byte { return [][]byte{answer(q, dnsmessage.RCodeNameError)} }, "", false},
		{"no record", func(q dnsmessage.Message) [][]byte { return [][]byte{answer(q, 0)} }, "", false},
		{"ambiguous", func(q dnsmessage.Message) [][]byte { return [][]byte{answer(q, 0, "a.lan.", "b.lan.")} }, "", false},
		{"unsafe name", func(q dnsmessage.Message) [][]byte { return [][]byte{answer(q, 0, "a\x1b[2J.lan.")} }, "", false},
		{"refused", func(q dnsmessage.Message) [][]byte { return [][]byte{answer(q, dnsmessage.RCodeRefused)} }, "", true},
		{"forged answers are skipped", func(q dnsmessage.Message) [][]byte {
			id, question := q, q
			id.ID++
			question.Questions = []dnsmessage.Question{{Name: dnsmessage.MustNewName("x."), Type: dnsmessage.TypePTR, Class: dnsmessage.ClassINET}}
			return [][]byte{{1, 2, 3}, answer(id, 0, "forged.lan."), answer(question, 0, "forged.lan."), answer(q, 0, "pc.lan.")}
		}, "pc.lan", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := dnsStub(t, tt.reply).Lookup(t.Context(), ip)
			if got != tt.want || (err != nil) != tt.fails {
				t.Errorf("got %q, %v", got, err)
			}
		})
	}
	t.Run("silent server", func(t *testing.T) {
		t.Parallel()
		start := time.Now()
		_, err := dnsStub(t, func(dnsmessage.Message) [][]byte { return nil }).Lookup(t.Context(), ip)
		if d := time.Since(start); err == nil || d > dnsAttempts*dnsTimeout+time.Second {
			t.Errorf("err = %v after %v", err, d)
		}
	})
	t.Run("shutdown does not wait", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
		defer cancel()
		start := time.Now()
		if _, err := dnsStub(t, func(dnsmessage.Message) [][]byte { return nil }).Lookup(ctx, ip); err == nil || time.Since(start) > time.Second {
			t.Errorf("err = %v after %v", err, time.Since(start))
		}
	})
}

func TestReverseName(t *testing.T) {
	for ip, want := range map[string]string{
		"192.168.1.10": "10.1.168.192.in-addr.arpa.",
		"fd00::1a":     "a.1." + strings.Repeat("0.", 28) + "d.f.ip6.arpa.",
	} {
		if got := reverseName(netip.MustParseAddr(ip)); got != want {
			t.Errorf("%s: %s, want %s", ip, got, want)
		}
	}
}

// A blocked task delays neither the listener nor its writes.
func TestTaskFailureDoesNotBlockListening(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newHandle()
		l := newLab(t, only(h), "eth0")
		l.Tasks = append(l.Tasks, func(ctx context.Context, sink Sink) {
			sink.Emit(inventory.Observation{MAC: "00:11:22:00:00:77", ObservedAt: time.Now()})
			<-ctx.Done()
		})
		l.start()
		h.frames <- arp(1)
		time.Sleep(flushEvery)
		l.wantWritten(2)
		if err := l.stop(); err != nil {
			t.Fatal(err)
		}
	})
}
