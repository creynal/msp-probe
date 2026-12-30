package directory

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/creynal/msp-probe/internal/health"
	"github.com/creynal/msp-probe/internal/inventory"
	"github.com/creynal/msp-probe/internal/measure"
	"github.com/creynal/msp-probe/internal/store"
)

// site is a real inventory fed by a collector whose directory and DNS are
// simulated.
type site struct {
	Collector
	t         *testing.T
	s         *store.Store
	log       bytes.Buffer
	computers []Computer
	err       error
	reads     int
	dns       map[string][]netip.Addr
	dnsErr    error
	asked     int
	state     health.State
	cause     string
	cancel    context.CancelFunc
	done      chan struct{}
	turn      sync.Mutex
}

// pass orders what the test and the collector do in turn: the simulated
// clock alone does not tell the race detector that they never overlap.
func (s *site) pass() {
	s.turn.Lock()
	defer s.turn.Unlock()
}

func newSite(t *testing.T) *site {
	dir := t.TempDir()
	st := &site{t: t, dns: make(map[string][]netip.Addr), done: make(chan struct{})}
	var err error
	if st.s, err = store.Open(t.Context(), filepath.Join(dir, "state"), time.Now); err != nil {
		t.Fatal(err)
	}
	st.Collector = Collector{
		Access: Access{PasswordFile: filepath.Join(dir, "password")}, Every: 6 * time.Hour, Now: time.Now,
		Log: slog.New(slog.NewTextHandler(&st.log, nil)),
		Known: func(ctx context.Context) (list []inventory.Location, err error) {
			err = st.s.Update(ctx, func(tx *sql.Tx) error { list, err = inventory.Locations(ctx, tx); return err })
			return list, err
		},
		Resolve: func(_ context.Context, name string, ipv6 bool) (list []netip.Addr, _ error) {
			st.pass()
			st.asked++
			for _, ip := range st.dns[name] {
				if ip.Is6() == ipv6 {
					list = append(list, ip)
				}
			}
			return list, st.dnsErr
		},
		query: func(context.Context, credentials) ([]Computer, error) {
			st.pass()
			st.reads++
			return st.computers, st.err
		},
	}
	write(t, st.PasswordFile, "synthetic", 0o600)
	return st
}

func (s *site) start() {
	ctx, cancel := context.WithCancel(s.t.Context())
	s.cancel = cancel
	go func() { s.Run(ctx, s); close(s.done) }()
}

func (s *site) stop() {
	s.cancel()
	<-s.done
	if err := s.s.Close(); err != nil {
		s.t.Fatal(err)
	}
}

func (s *site) wait(d time.Duration) {
	s.pass()
	time.Sleep(d)
	synctest.Wait()
}

func (s *site) Emit(o inventory.Observation) {
	if err := s.s.Update(s.t.Context(), func(tx *sql.Tx) error { _, err := inventory.Apply(s.t.Context(), tx, o); return err }); err != nil {
		s.t.Error(err)
	}
}
func (s *site) Measure(measure.Record)    {}
func (s *site) Sample(measure.Sample)     {}
func (s *site) Download(measure.Download) {}
func (s *site) Report(name string, state health.State, err error) {
	s.pass()
	if name != health.Directory {
		s.t.Errorf("collector %q", name)
	}
	s.state, s.cause = health.Healthy, ""
	if err != nil {
		s.state, s.cause = state, err.Error()
	}
}

// see is a device that uses an address and announces a name.
func (s *site) see(mac, name string, ips ...string) {
	o := inventory.Observation{Source: "dhcp", Kind: inventory.Presence, ObservedAt: time.Now().UTC(), Segment: "eth0", MAC: mac}
	for _, ip := range ips {
		o.IPs = append(o.IPs, netip.MustParseAddr(ip))
	}
	if name != "" {
		o.Attributes = []inventory.Attribute{{Name: inventory.AttrName, Value: name, Confidence: inventory.Medium, Rule: "test"}}
	}
	s.Emit(o)
}

func (s *site) devices() (list []inventory.Device) {
	s.t.Helper()
	if err := s.s.Update(s.t.Context(), func(tx *sql.Tx) (err error) {
		list, err = inventory.Read(s.t.Context(), tx, inventory.Freshness{Now: time.Now(), RecentAfter: 15 * time.Minute})
		return err
	}); err != nil {
		s.t.Fatal(err)
	}
	return list
}

// holder returns the identifier of the account linked to a card, if any.
func (s *site) holder(mac string) string {
	s.t.Helper()
	found := "absent"
	var last time.Time
	for _, d := range s.devices() {
		for _, i := range d.Interfaces {
			if i.MAC == mac && !i.LastSeen.Before(last) {
				last, found = i.LastSeen, ""
				if len(d.ExternalIDs) > 0 {
					found = d.ExternalIDs[0].Value
				}
			}
		}
	}
	return found
}

func addr(list ...string) (out []netip.Addr) {
	for _, ip := range list {
		out = append(out, netip.MustParseAddr(ip))
	}
	return out
}

const (
	mac1 = "00:11:22:00:00:01"
	mac2 = "00:11:22:00:00:02"
	mac3 = "00:11:22:00:00:03"
)

func computer(guid, name string) Computer {
	return Computer{GUID: guid, Name: name, OS: "Windows 11 Pro", OSVersion: "10.0 (26100)"}
}

func TestMatchNeedsTwoAgreements(t *testing.T) {
	const long = "very-long-computer-name"
	for name, tt := range map[string]struct {
		announced string
		ips       []string
		dns       map[string][]netip.Addr
		computers []Computer
		want      string
	}{
		"both":                {"PC-1", []string{"192.168.1.10"}, map[string][]netip.Addr{"pc-1.corp.test": addr("192.168.1.10")}, []Computer{computer("G1", "pc-1.corp.test")}, "G1"},
		"full name announced": {"pc-1.corp.test", []string{"192.168.1.10"}, map[string][]netip.Addr{"pc-1.corp.test": addr("192.168.1.10")}, []Computer{computer("G1", "pc-1.corp.test")}, "G1"},
		"ipv6":                {"PC-1", []string{"fe80::1", "fd00::1"}, map[string][]netip.Addr{"pc-1.corp.test": addr("fd00::1")}, []Computer{computer("G1", "pc-1.corp.test")}, "G1"},
		"cut by netbios":      {strings.ToUpper(long[:15]), []string{"192.168.1.10"}, map[string][]netip.Addr{long + ".corp.test": addr("192.168.1.10")}, []Computer{computer("G1", long+".corp.test")}, "G1"},
		"name alone":          {"PC-1", []string{"192.168.1.10"}, map[string][]netip.Addr{"pc-1.corp.test": addr("192.168.1.99")}, []Computer{computer("G1", "pc-1.corp.test")}, ""},
		"name not in the dns": {"PC-1", []string{"192.168.1.10"}, nil, []Computer{computer("G1", "pc-1.corp.test")}, ""},
		"address alone":       {"PRINTER", []string{"192.168.1.10"}, map[string][]netip.Addr{"pc-1.corp.test": addr("192.168.1.10")}, []Computer{computer("G1", "pc-1.corp.test")}, ""},
		"nothing announced":   {"", []string{"192.168.1.10"}, map[string][]netip.Addr{"pc-1.corp.test": addr("192.168.1.10")}, []Computer{computer("G1", "pc-1.corp.test")}, ""},
		"two domains": {"PC-1", []string{"192.168.1.10"}, map[string][]netip.Addr{"pc-1.a.test": addr("192.168.1.10"), "pc-1.b.test": addr("192.168.1.10")},
			[]Computer{computer("G1", "pc-1.a.test"), computer("G2", "pc-1.b.test")}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := newSite(t)
				s.computers = tt.computers
				if tt.dns != nil {
					s.dns = tt.dns
				}
				s.see(mac1, tt.announced, tt.ips...)
				s.start()
				defer s.stop()
				s.wait(time.Minute)
				if got := s.holder(mac1); got != tt.want {
					t.Errorf("linked to %q, want %q", got, tt.want)
				}
				if s.state != health.Healthy {
					t.Errorf("state %s, %s", s.state, s.cause)
				}
			})
		})
	}
}

func TestDirectoryProvesNoPresence(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newSite(t)
		old := computer("G2", "old.corp.test")
		dc := Computer{GUID: "G3", Name: "dc1.corp.test", OS: "Samba", Controller: true}
		s.computers = []Computer{computer("G1", "pc-1.corp.test"), old, dc}
		s.dns["pc-1.corp.test"] = addr("192.168.1.10")
		s.start()
		defer s.stop()
		s.wait(time.Minute)
		for _, d := range s.devices() {
			if d.State != inventory.StateExternal || d.LastSeen != nil || d.FirstSeen != nil {
				t.Errorf("%+v is present", d)
			}
		}
		// The computer arrives later: recognized without reading again.
		s.see(mac1, "PC-1", "192.168.1.10")
		s.wait(time.Minute)
		list := s.devices()
		if s.reads != 1 || len(list) != 3 || s.holder(mac1) != "G1" {
			t.Fatalf("%d readings, %+v", s.reads, list)
		}
		for _, d := range list {
			switch d.ExternalIDs[0].Value {
			case "G1":
				if d.State != inventory.StateRecent || d.Type != inventory.TypeWorkstation || d.Attributes[inventory.AttrName].Value != "pc-1.corp.test" ||
					len(d.Attributes[inventory.AttrName].Conflicts) != 0 {
					t.Errorf("computer = %+v", d)
				}
			case "G3":
				if d.Type != inventory.TypeServer || len(d.Roles) != 1 {
					t.Errorf("controller = %+v", d)
				}
			}
		}
		asked := s.asked
		s.wait(time.Hour)
		if s.asked != asked || s.reads != 1 {
			t.Errorf("%d more questions, %d readings", s.asked-asked, s.reads)
		}
		s.wait(6 * time.Hour)
		if s.reads != 2 {
			t.Errorf("%d readings after 7 h", s.reads)
		}
	})
}

// Two cards of a laptop become one device; a dock used by two laptops
// follows the latest.
func TestSeveralCardsAndDock(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newSite(t)
		s.computers = []Computer{computer("G1", "lap-1.corp.test"), computer("G2", "lap-2.corp.test")}
		s.dns["lap-1.corp.test"] = addr("192.168.1.10", "192.168.1.11")
		s.dns["lap-2.corp.test"] = addr("192.168.1.20")
		s.see(mac1, "LAP-1", "192.168.1.10")
		s.see(mac2, "LAP-1", "192.168.1.11")
		s.start()
		defer s.stop()
		s.wait(time.Minute)
		if a, b, n := s.holder(mac1), s.holder(mac2), len(s.devices()); a != "G1" || b != "G1" || n != 2 {
			t.Fatalf("cards of %q and %q, %d devices", a, b, n)
		}
		s.see(mac1, "LAP-2", "192.168.1.20")
		s.wait(2 * time.Minute)
		if got := s.holder(mac1); got != "G2" {
			t.Errorf("dock of %q, want G2", got)
		}
		if n := len(s.devices()); n != 2 {
			t.Errorf("%d devices", n)
		}
		s.dns["lap-1.corp.test"] = addr("192.168.1.10")
		s.see(mac1, "LAP-1", "192.168.1.10")
		s.wait(2 * time.Minute)
		if got := s.holder(mac1); got != "G1" {
			t.Errorf("dock of %q, want G1", got)
		}
		s.wait(8 * time.Hour) // older names do not bring it back
		s.see(mac1, "", "192.168.1.10")
		s.wait(time.Hour)
		if got := s.holder(mac1); got != "G1" {
			t.Errorf("dock of %q after several readings, want G1", got)
		}
	})
}

func TestRefusedAccountIsNotRetried(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newSite(t)
		s.err = failure{health.Denied, health.CauseCredentials, "account or password refused"}
		s.start()
		defer s.stop()
		s.wait(23 * time.Hour)
		if s.reads != 1 || s.state != health.Denied || strings.Count(s.log.String(), "level=WARN") != 1 {
			t.Fatalf("%d attempts, %s\n%s", s.reads, s.state, &s.log)
		}
		s.wait(2 * time.Hour)
		if s.reads != 2 {
			t.Errorf("%d attempts after a day, want 2", s.reads)
		}
		s.err, s.computers = nil, []Computer{computer("G1", "pc.corp.test")}
		write(t, s.PasswordFile, "renewed", 0o600)
		s.wait(7 * time.Minute)
		if s.reads != 3 || s.state != health.Healthy || !strings.Contains(s.log.String(), "restored") {
			t.Errorf("%d attempts, %s after the renewal", s.reads, s.state)
		}
	})
}

func TestOutages(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newSite(t)
		s.computers = []Computer{computer("G1", "pc-1.corp.test")}
		s.dnsErr = errors.New("no answer")
		s.see(mac1, "PC-1", "192.168.1.10")
		s.start()
		defer s.stop()
		s.wait(time.Minute)
		if s.state != health.Partial || !strings.Contains(s.cause, "DNS") || s.holder(mac1) != "" {
			t.Errorf("without DNS: %s, %s", s.state, s.cause)
		}
		s.dns["pc-1.corp.test"], s.dnsErr = addr("192.168.1.10"), nil
		s.wait(time.Minute)
		if s.state != health.Healthy || s.holder(mac1) != "G1" {
			t.Errorf("DNS back: %s, %s", s.state, s.cause)
		}

		// The previous list still helps, but is no longer confirmed.
		documented := s.devices()[0].Attributes[inventory.AttrOS].ObservedAt
		s.computers, s.err = nil, failure{health.Unreachable, health.CauseRefused, "cannot connect"}
		s.wait(6 * time.Hour)
		if s.state != health.Unreachable || !s.devices()[0].Attributes[inventory.AttrOS].ObservedAt.Equal(documented) {
			t.Errorf("outage: %s, documented %v then %v", s.state, documented, s.devices()[0].Attributes[inventory.AttrOS].ObservedAt)
		}
		reads := s.reads
		s.wait(12 * time.Hour)
		if n := s.reads - reads; n < 10 || n > 16 {
			t.Errorf("%d attempts in 12 h of outage", n)
		}
		s.dns["pc-1.corp.test"] = addr("192.168.1.30")
		s.see(mac3, "PC-1", "192.168.1.30")
		s.wait(2 * time.Minute)
		if s.holder(mac3) != "G1" {
			t.Error("a new card is not recognized during an outage")
		}
		if s.state != health.Unreachable {
			t.Errorf("the outage is hidden: %s", s.state)
		}

		// An empty answer confirms nobody either.
		documented = s.devices()[0].Attributes[inventory.AttrOS].ObservedAt
		s.err = failure{health.Partial, health.CauseEmpty, "no readable computer"}
		s.wait(2 * time.Hour)
		if s.state != health.Partial || !s.devices()[0].Attributes[inventory.AttrOS].ObservedAt.Equal(documented) {
			t.Errorf("empty answer: %s", s.state)
		}
	})
}
