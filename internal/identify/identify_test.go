package identify

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/creynal/msp-probe/internal/collect"
	"github.com/creynal/msp-probe/internal/health"
	"github.com/creynal/msp-probe/internal/inventory"
	"github.com/creynal/msp-probe/internal/measure"
)

const (
	macA = "00:11:22:00:00:0a"
	macB = "00:11:22:00:00:0b"
)

type contactMade struct {
	at     time.Time
	target string
	source netip.Addr
}

// site simulates the devices, their services and the sink.
type site struct {
	collect.Sink // the other methods are not used
	mu           sync.Mutex
	devices      []Candidate
	serve        map[uint16]func(net.Conn) // nil: refused
	dialError    error
	holds        func() bool
	contacts     []contactMade
	emitted      []inventory.Observation
	reports      []string
}

func (s *site) Emit(o inventory.Observation) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := o.Validate(); err != nil {
		panic(err)
	}
	s.emitted = append(s.emitted, o)
}
func (s *site) Measure(measure.Record) {}
func (s *site) Report(name string, state health.State, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err == nil {
		state = health.Healthy
	}
	s.reports = append(s.reports, name+" "+string(state)+" "+health.CodeOf(err))
}

func (s *site) dial(_ context.Context, source netip.Addr, target netip.AddrPort) (net.Conn, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.contacts = append(s.contacts, contactMade{time.Now(), target.String(), source})
	if s.dialError != nil {
		return nil, s.dialError
	}
	serve := s.serve[target.Port()]
	if serve == nil {
		return nil, &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}
	}
	client, server := net.Pipe()
	go func() {
		defer server.Close()
		serve(server)
	}()
	return client, nil
}

func (s *site) targets() []string {
	var out []string
	for _, c := range s.contacts {
		out = append(out, c.target)
	}
	return out
}

func (s *site) collector(protocols ...string) *Collector {
	prefixes := func(list ...string) (out []netip.Prefix) {
		for _, p := range list {
			out = append(out, netip.MustParsePrefix(p))
		}
		return out
	}
	return &Collector{
		Scope:     collect.Scope{Interfaces: []string{"eth0"}, Segments: prefixes("192.168.1.0/24", "192.168.9.0/24"), Exclusions: prefixes("192.168.1.250/32")},
		Protocols: protocols, After: 24 * time.Hour, Every: 168 * time.Hour, RecentAfter: 15 * time.Minute,
		Load: func(context.Context) ([]Candidate, error) { return s.devices, nil },
		Holds: func(context.Context, string, string, netip.Addr) (bool, error) {
			return s.holds == nil || s.holds(), nil
		},
		Addresses: func(string) ([]netip.Prefix, error) { return prefixes("192.168.1.2/24"), nil },
		Dial:      s.dial, Now: time.Now, Log: slog.New(slog.DiscardHandler),
	}
}

// device was first seen two days ago and is still there.
func device(mac, ip string, attributes ...string) Candidate {
	first, now := time.Now().Add(-48*time.Hour), time.Now().Add(24*time.Hour) // stays recent during the test
	d := inventory.Device{Type: inventory.TypeUnknown, State: inventory.StateRecent, FirstSeen: &first, LastSeen: &now,
		Interfaces: []inventory.Interface{{MAC: mac, LastSeen: now}},
		Addresses:  []inventory.Address{{IP: ip, Segment: "eth0", LastSeen: now}}, Attributes: map[string]inventory.Value{}}
	for i := 0; i < len(attributes); i += 2 {
		if attributes[i] == inventory.AttrType {
			d.Type = attributes[i+1]
		}
		d.Attributes[attributes[i]] = inventory.Value{Evidence: inventory.Evidence{Value: attributes[i+1]}}
	}
	return Candidate{Device: d}
}

func runFor(t *testing.T, d time.Duration, c *Collector, s *site) {
	t.Helper()
	c.RecentAfter = 48 * time.Hour // the simulated devices do not talk
	ctx, cancel := context.WithTimeout(t.Context(), d)
	defer cancel()
	c.Run(ctx, s)
}

var all = []string{"ssh", "ipp", "http", "smb", "rdp"}

func TestOrderAndPace(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		s := &site{devices: []Candidate{device(macA, "192.168.1.10"), device(macB, "192.168.1.11")}}
		runFor(t, 20*time.Hour, s.collector(all...), s)
		want := []string{
			"192.168.1.10:22", "192.168.1.11:22", "192.168.1.10:631", "192.168.1.11:631", "192.168.1.10:80", "192.168.1.11:80",
			"192.168.1.10:445", "192.168.1.11:445", "192.168.1.10:3389", "192.168.1.11:3389"}
		if got := s.targets(); !slices.Equal(got, want) {
			t.Fatalf("contacts = %v", got)
		}
		last := make(map[string]time.Time)
		for i, c := range s.contacts {
			host, _, _ := strings.Cut(c.target, ":")
			if i == 0 && c.at.Sub(start) != startDelay {
				t.Errorf("first contact after %v", c.at.Sub(start))
			}
			if i > 0 && c.at.Sub(s.contacts[i-1].at) < 10*time.Second {
				t.Errorf("%v after the previous contact", c.at.Sub(s.contacts[i-1].at))
			}
			if at, ok := last[host]; ok && c.at.Sub(at) < 10*time.Minute {
				t.Errorf("%s contacted twice within %v", host, c.at.Sub(at))
			}
			last[host] = c.at
			if c.source != netip.MustParseAddr("192.168.1.2") {
				t.Errorf("source %v", c.source)
			}
		}
		for _, o := range s.emitted {
			if o.Attempt.Outcome != closed || o.Kind != inventory.Documentary || len(o.Attributes) > 0 {
				t.Errorf("unexpected %+v", o)
			}
		}
		if s.reports[0] != "identification healthy " {
			t.Errorf("a closed port is not a failure: %v", s.reports[0])
		}
	})
}

func TestChoiceOfTheService(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const kind, system, model, vendor = inventory.AttrType, inventory.AttrOS, inventory.AttrModel, inventory.AttrVendor
		for _, tt := range []struct {
			name       string
			attributes []string
			allowed    []string
			want       string // ports
		}{
			{"unknown, default protocols", nil, all[:3], "22 631 80"},
			{"printer", []string{kind, "printer"}, all, "631 80"},
			{"known printer", []string{kind, "printer", model, "X"}, all, ""},
			{"camera", []string{kind, "camera"}, all, "80 22"},
			{"windows", []string{system, "Windows"}, all, "445 3389"},
			{"windows without smb nor rdp", []string{system, "Windows"}, all[:3], ""},
			{"windows workstation", []string{kind, "workstation", system, "Windows"}, all, ""},
			{"server without system", []string{kind, "server"}, all, "22 445 3389"},
			{"smartphone", []string{kind, "smartphone"}, all, ""},
			{"tablet", []string{kind, "tablet"}, all, ""},
			{"unknown apple device", []string{vendor, "Apple"}, all, ""},
		} {
			s := &site{devices: []Candidate{device(macA, "192.168.1.10", tt.attributes...)}}
			runFor(t, 5*time.Hour, s.collector(tt.allowed...), s)
			if got, want := strings.Join(s.targets(), " "), strings.TrimSpace(strings.ReplaceAll(" "+tt.want, " ", " 192.168.1.10:")); got != want && !(tt.want == "" && got == "") {
				t.Errorf("%s: %q, want %q", tt.name, got, want)
			}
		}
	})
}

func TestNeverContacted(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for name, change := range map[string]func(*Candidate, *Collector){
			"excluded":             func(d *Candidate, _ *Collector) { d.Addresses[0].IP = "192.168.1.250" },
			"outside the segments": func(d *Candidate, _ *Collector) { d.Addresses[0].IP = "10.0.0.5" },
			"behind a router":      func(d *Candidate, _ *Collector) { d.Addresses[0].IP = "192.168.9.5" },
			"this machine":         func(d *Candidate, _ *Collector) { d.Addresses[0].IP = "192.168.1.2" },
			"broadcast":            func(d *Candidate, _ *Collector) { d.Addresses[0].IP = "192.168.1.255" },
			"IPv6":                 func(d *Candidate, _ *Collector) { d.Addresses[0].IP = "fd00::1" },
			"another interface":    func(d *Candidate, _ *Collector) { d.Addresses[0].Segment = "eth1" },
			"reassigned address":   func(d *Candidate, _ *Collector) { d.Addresses[0].Reassigned = true },
			"address in conflict":  func(d *Candidate, _ *Collector) { d.Addresses[0].Conflict = true },
			"old address":          func(d *Candidate, _ *Collector) { d.Addresses[0].LastSeen = time.Now().Add(-72 * time.Hour) },
			"shared card":          func(d *Candidate, _ *Collector) { d.Interfaces[0].Shared = true },
			"gone":                 func(d *Candidate, _ *Collector) { d.State = inventory.StateStale },
			"never seen":           func(d *Candidate, _ *Collector) { d.FirstSeen = nil },
			"too recent":           func(d *Candidate, _ *Collector) { *d.FirstSeen = time.Now().Add(-time.Hour) },
			"outside the hours":    func(_ *Candidate, c *Collector) { c.Active = func(time.Time) bool { return false } },
			"address taken over": func(_ *Candidate, c *Collector) {
				c.Holds = func(context.Context, string, string, netip.Addr) (bool, error) { return false, nil }
			},
		} {
			d := device(macA, "192.168.1.10")
			s := &site{devices: []Candidate{d}}
			c := s.collector(all...)
			change(&s.devices[0], c)
			runFor(t, 5*time.Hour, c, s)
			if len(s.contacts) > 0 {
				t.Errorf("%s: contacted %v", name, s.targets())
			}
			if name == "outside the hours" && s.reports[0] != "identification disabled schedule" {
				t.Errorf("%s: %v", name, s.reports[0])
			}
		}
	})
}

// A restart relies on the attempts read from the database.
func TestAttemptsAreRemembered(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d := device(macA, "192.168.1.10")
		now := time.Now()
		d.Attempts = map[string]time.Time{"ssh": now.Add(-time.Hour), "ipp": now.Add(-169 * time.Hour), "http": now.Add(-167 * time.Hour)}
		s := &site{devices: []Candidate{d}}
		runFor(t, 30*time.Minute, s.collector(all[:3]...), s)
		if got := s.targets(); !slices.Equal(got, []string{"192.168.1.10:631"}) {
			t.Errorf("contacts = %v", got)
		}
		d.Attempts = map[string]time.Time{"ssh": now.Add(29 * time.Minute)}
		s = &site{devices: []Candidate{d}}
		runFor(t, 5*time.Minute, s.collector(all[:3]...), s)
		if len(s.contacts) > 0 {
			t.Errorf("contacted right after another service: %v", s.targets())
		}
	})
}

func TestAnswerIsAttributedToItsDevice(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ssh := func(c net.Conn) {
			io.WriteString(c, "SSH-2.0-OpenSSH_9.2p1 Debian-2\r\n")
			io.Copy(io.Discard, c)
		}
		s := &site{devices: []Candidate{device(macA, "192.168.1.10")}, serve: map[uint16]func(net.Conn){22: ssh}}
		runFor(t, 5*time.Minute, s.collector("ssh"), s)
		if len(s.emitted) != 1 {
			t.Fatalf("emitted %+v", s.emitted)
		}
		o := s.emitted[0]
		if o.MAC != macA || o.Segment != "eth0" || o.Source != "ssh" || o.Attempt != (inventory.Attempt{Protocol: "ssh", Outcome: answered}) ||
			len(o.Attributes) != 1 || o.Attributes[0].Value != "SSH-2.0-OpenSSH_9.2p1 Debian-2" || len(o.IPs) > 0 {
			t.Errorf("emitted %+v", o)
		}

		// The address goes to another device during the exchange.
		checks := 0
		s = &site{devices: s.devices, serve: s.serve, holds: func() bool { checks++; return checks == 1 }}
		runFor(t, 5*time.Minute, s.collector("ssh"), s)
		if o := s.emitted[0]; len(s.emitted) != 1 || o.Attempt.Outcome != moved || len(o.Attributes) > 0 {
			t.Errorf("answer of another device kept: %+v", s.emitted)
		}

		// The end of the service leaves a trace of the contact.
		s = &site{devices: s.devices, serve: s.serve}
		runFor(t, startDelay+time.Second, s.collector("ssh"), s)
		if len(s.emitted) != 1 || s.emitted[0].Attempt.Outcome != interrupted {
			t.Errorf("emitted %+v", s.emitted)
		}
	})
}

func TestHostileServices(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mute := func(c net.Conn) { io.Copy(io.Discard, c) }
		endless := func(c net.Conn) {
			go io.Copy(io.Discard, c)
			for {
				if _, err := c.Write([]byte(strings.Repeat("x", 1000))); err != nil {
					return
				}
			}
		}
		slow := func(c net.Conn) {
			go io.Copy(io.Discard, c)
			for {
				if _, err := c.Write([]byte("S")); err != nil {
					return
				}
				time.Sleep(time.Second)
			}
		}
		for _, protocol := range all {
			for name, tt := range map[string]struct {
				serve func(net.Conn)
				want  string
			}{"mute": {mute, silent}, "endless": {endless, invalid}, "slow": {slow, ""}, "closes": {func(net.Conn) {}, invalid}} {
				s := &site{devices: []Candidate{device(macA, "192.168.1.10")}, serve: map[uint16]func(net.Conn){protocols[protocol].port: tt.serve}}
				start := time.Now()
				runFor(t, 5*time.Minute, s.collector(protocol), s)
				if len(s.emitted) != 1 || len(s.emitted[0].Attributes) > 0 || s.emitted[0].Attempt.Outcome == answered ||
					tt.want != "" && s.emitted[0].Attempt.Outcome != tt.want {
					t.Errorf("%s, %s: %+v", protocol, name, s.emitted)
				}
				if d := time.Since(start); d > 6*time.Minute {
					t.Errorf("%s, %s: %v", protocol, name, d)
				}
			}
		}
	})
}

func TestLocalProblem(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &site{devices: []Candidate{device(macA, "192.168.1.10"), device(macB, "192.168.1.11")}, dialError: &net.OpError{Op: "dial", Err: syscall.ENETUNREACH}}
		runFor(t, 5*time.Minute, s.collector("ssh"), s)
		if len(s.contacts) != 1 || s.reports[0] != "identification partial no_route" {
			t.Errorf("contacts %v, reports %v", s.targets(), s.reports)
		}
	})
}

// Dial is the only real network access: an ordinary connection.
func TestDial(t *testing.T) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	from := make(chan string, 1)
	go func() {
		c, err := l.Accept()
		if err == nil {
			from <- c.RemoteAddr().(*net.TCPAddr).IP.String()
			c.Close()
		}
	}()
	c, err := Dial(t.Context(), netip.MustParseAddr("127.0.0.2"), l.Addr().(*net.TCPAddr).AddrPort())
	if err != nil {
		t.Skipf("no second loopback address here: %v", err)
	}
	c.Close()
	if got := <-from; got != "127.0.0.2" {
		t.Errorf("source %s", got)
	}
	l.Close()
	if _, err := Dial(t.Context(), netip.MustParseAddr("127.0.0.1"), l.Addr().(*net.TCPAddr).AddrPort()); !errors.Is(err, syscall.ECONNREFUSED) {
		t.Errorf("err = %v", err)
	}
}
