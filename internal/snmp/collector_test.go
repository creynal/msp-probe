package snmp

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"net/netip"
	"os"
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

const (
	base  = "00:1b:54:00:00:00"
	card1 = "00:1b:54:00:00:01"
	card2 = "00:1b:54:00:00:02"
	other = "00:11:22:00:00:0a"
)

func u(n uint64) *uint64 { return &n }

func TestDifference(t *testing.T) {
	const five = 5 * time.Minute
	tests := []struct {
		name         string
		old, current *uint64
		wide, was    bool
		position     int
		speed        uint64
		elapsed      time.Duration
		want         *uint64
	}{
		{"64 bits", u(1e12), u(1e12 + 5), true, true, inOctets, 1e10, five, u(5)},
		{"nothing gained", u(7), u(7), true, true, outOctets, 1e10, five, u(0)},
		{"64 bits reset", u(1e12), u(5), true, true, inOctets, 1e10, five, nil},
		{"absent", nil, u(5), true, true, inErrors, 1e9, five, nil},
		{"no longer there", u(5), nil, true, true, inErrors, 1e9, five, nil},
		{"other width", u(5), u(9), true, false, inOctets, 1e9, five, nil},
		{"32 bits", u(1000), u(3000), false, false, inOctets, 1e7, five, u(2000)},
		{"32 bits full once", u(1<<32 - 10), u(90), false, false, outOctets, 1e7, five, u(100)},
		{"32 bits reset", u(3e9), u(90), false, false, inOctets, 1e7, five, nil},
		{"32 bits too fast to tell", u(1000), u(3000), false, false, inOctets, 1e9, five, nil},
		{"32 bits fast but often read", u(1000), u(3000), false, false, inOctets, 1e9, 20 * time.Second, u(2000)},
		{"32 bits, unknown speed", u(1000), u(3000), false, false, inOctets, 0, five, nil},
		{"errors", u(3), u(8), false, false, inErrors, 1e9, five, u(5)},
		{"errors reset", u(8), u(3), false, false, inErrors, 1e9, five, nil},
	}
	for _, test := range tests {
		q, p := port{wide: test.was}, port{wide: test.wide, speed: test.speed}
		q.counters[test.position], p.counters[test.position] = test.old, test.current
		got := difference(q, p, test.position, test.elapsed)
		if (got == nil) != (test.want == nil) || got != nil && *got != *test.want {
			t.Errorf("%s: got %v, want %v", test.name, got, test.want)
		}
	}
}

func TestSince(t *testing.T) {
	start := time.Unix(1e9, 0)
	tests := []struct {
		name          string
		before, after uint32
		wall          time.Duration
		elapsed       time.Duration
		restarted     bool
	}{
		{"steady", 1000, 31000, 5 * time.Minute, 5 * time.Minute, false},
		{"slightly slow", 1000, 30500, 5 * time.Minute, 295 * time.Second, false},
		{"restarted", 360000, 2000, 5 * time.Minute, 0, true},
		{"restarted, already running longer", 1000, 20000, 5 * time.Minute, 0, true},
		{"497 days", 1<<32 - 10000, 20000, 5 * time.Minute, 5 * time.Minute, false},
		{"restarted just before 497 days", 1<<32 - 10000, 5000, 5 * time.Minute, 0, true},
		{"long outage", 1000, 1000 + 8640000, 24 * time.Hour, 24 * time.Hour, false},
	}
	for _, test := range tests {
		elapsed, restarted := since(&reading{at: start, uptime: test.before}, &reading{at: start.Add(test.wall), uptime: test.after})
		if elapsed != test.elapsed || restarted != test.restarted {
			t.Errorf("%s: got %s, %v", test.name, elapsed, restarted)
		}
	}
}

func TestSample(t *testing.T) {
	origin := time.Now()
	before, after := working(origin), working(origin)
	after.at, after.uptime = after.at.Add(time.Minute), after.uptime+6000
	d := device{Target: Target{Address: netip.MustParseAddrPort("192.168.1.2:161")}, previous: before}
	if s := d.sample(after.at, after, ""); s.ElapsedMS != 60000 || len(s.Interfaces) != 1 || s.Interfaces[0].InOctets == nil {
		t.Fatalf("sample %+v", s)
	}
	for name, change := range map[string]func(p *port){
		"reset by hand": func(p *port) { p.discontinuity = 1234 }, "renamed": func(p *port) { p.name = "Te1/1" }, "other card": func(p *port) { p.mac = other },
	} {
		after.ports = working(origin).ports
		change(&after.ports[0])
		if s := d.sample(after.at, after, ""); s.Interfaces[0].InOctets != nil {
			t.Errorf("%s: compared", name)
		}
	}
	after.ports = nil
	for i := range maxPorts + 1 {
		after.ports = append(after.ports, port{index: i + 1, status: "up"})
	}
	if s := d.sample(after.at, after, ""); len(s.Interfaces) != maxPorts || !s.Truncated {
		t.Errorf("%d interfaces, truncated %v", len(s.Interfaces), s.Truncated)
	}
}

func TestLocate(t *testing.T) {
	now := time.Unix(1e9, 0)
	target := Target{Address: netip.MustParseAddrPort("192.168.1.2:161")}
	at := func(ip, mac string, age time.Duration) inventory.Location {
		return inventory.Location{Segment: "eth0", IP: netip.MustParseAddr(ip), MAC: mac, LastSeen: now.Add(-age)}
	}
	ports := []port{{index: 1, mac: "02:00:00:00:00:01"}, {index: 2, mac: "00:00:5e:00:01:01"}, {index: 3, mac: card1}, {index: 4, mac: card2}}
	tests := []struct {
		name     string
		r        reading
		known    []inventory.Location
		mac      string
		segment  string
		verified bool
	}{
		{"both agree", reading{bridge: base, ports: ports}, []inventory.Location{at("192.168.1.9", card1, 0), at("192.168.1.2", card2, 0)}, card2, "eth0", true},
		{"private card seen", reading{ports: ports}, []inventory.Location{at("192.168.1.2", "02:00:00:00:00:01", 0)}, "02:00:00:00:00:01", "eth0", true},
		{"the address belongs to another device", reading{bridge: base, ports: ports}, []inventory.Location{at("192.168.1.2", other, 0)}, base, "", false},
		{"behind a router", reading{ports: ports}, nil, card1, "", false},
		{"bridge without a real address", reading{bridge: "02:00:00:00:00:09", ports: ports}, nil, card1, "", false},
		{"redundant routers", reading{ports: ports[1:2]}, []inventory.Location{at("192.168.1.2", "00:00:5e:00:01:01", time.Hour)}, "", "", false},
		{"no card told, seen now", reading{}, []inventory.Location{at("192.168.1.2", other, time.Minute)}, other, "eth0", true},
		{"no card told, seen long ago", reading{}, []inventory.Location{at("192.168.1.2", other, time.Hour)}, "", "", false},
		{"no card told, two users", reading{}, []inventory.Location{at("192.168.1.2", other, 0), at("192.168.1.2", card1, 0)}, "", "", false},
		{"invalid cards", reading{bridge: "00:00:00:00:00:00", ports: []port{{mac: "ff:ff:ff:ff:ff:ff"}, {mac: "01:00:5e:00:00:01"}}}, nil, "", "", false},
	}
	for _, test := range tests {
		mac, segment, verified := test.r.locate(target, test.known, now.Add(-15*time.Minute))
		if mac != test.mac || segment != test.segment || verified != test.verified {
			t.Errorf("%s: got %q, %q, %v", test.name, mac, segment, verified)
		}
	}
}

// site runs the collector against simulated devices and a real database.
type site struct {
	Collector
	t       *testing.T
	s       *store.Store
	mu      sync.Mutex
	log     bytes.Buffer
	answer  func(name string) (*reading, error)
	reads   map[string]int
	running int
	most    int
	takes   time.Duration
	samples []measure.Sample
	told    int // descriptions of a device
	states  map[string]health.State
	causes  map[string]string
	stop    func()
}

func newSite(t *testing.T, names ...string) *site {
	dir := t.TempDir()
	x := &site{t: t, reads: make(map[string]int), states: make(map[string]health.State), causes: make(map[string]string)}
	var err error
	if x.s, err = store.Open(t.Context(), filepath.Join(dir, "state"), time.Now); err != nil {
		t.Fatal(err)
	}
	x.Collector = Collector{
		RecentAfter: 15 * time.Minute, Now: time.Now, Log: slog.New(slog.NewTextHandler(&x.log, nil)),
		Local: func(Target) bool { return true },
		Known: func(ctx context.Context) (list []inventory.Location, err error) {
			err = x.s.Update(ctx, func(tx *sql.Tx) error { list, err = inventory.Locations(ctx, tx); return err })
			return list, err
		},
		query: func(_ context.Context, target Target, _ credentials) (*reading, error) {
			x.mu.Lock()
			x.reads[target.Name]++
			x.running++
			x.most = max(x.most, x.running)
			answer, takes := x.answer, x.takes
			x.mu.Unlock()
			time.Sleep(takes)
			x.mu.Lock()
			defer x.mu.Unlock()
			x.running--
			return answer(target.Name)
		},
	}
	for i, name := range names {
		file := filepath.Join(dir, name)
		x.secret(file, "synthetic")
		x.Targets = append(x.Targets, Target{Name: name, Address: netip.AddrPortFrom(netip.AddrFrom4([4]byte{192, 168, 1, byte(2 + i)}), 161),
			Version: Version2c, CommunityFile: file, Every: 5 * time.Minute})
	}
	return x
}

func (x *site) secret(path, text string) {
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		x.t.Fatal(err)
	}
}

func (x *site) start() {
	ctx, cancel := context.WithCancel(x.t.Context())
	done := make(chan struct{})
	go func() { x.Run(ctx, x); close(done) }()
	x.stop = func() {
		cancel()
		<-done
		if err := x.s.Close(); err != nil {
			x.t.Error(err)
		}
	}
}

func (x *site) wait(d time.Duration) { time.Sleep(d); synctest.Wait() }

func (x *site) Emit(o inventory.Observation) {
	x.mu.Lock()
	if o.Source == inventory.SourceSNMP {
		x.told++
	}
	x.mu.Unlock()
	if err := x.s.Update(x.t.Context(), func(tx *sql.Tx) error { _, err := inventory.Apply(x.t.Context(), tx, o); return err }); err != nil {
		x.t.Error(err)
	}
}
func (x *site) Measure(measure.Record) {}
func (x *site) Sample(s measure.Sample) {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.samples = append(x.samples, s)
}
func (x *site) Report(name string, state health.State, err error) {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.states[name], x.causes[name] = health.Healthy, ""
	if err != nil {
		x.states[name], x.causes[name] = state, err.Error()
	}
}

// take returns the samples received since the last call, and what the
// devices answer from now on.
func (x *site) take(answer func(name string) (*reading, error)) (list []measure.Sample, reads map[string]int) {
	x.mu.Lock()
	defer x.mu.Unlock()
	list, reads = x.samples, x.reads
	x.samples, x.reads = nil, make(map[string]int)
	if answer != nil {
		x.answer = answer
	}
	return list, reads
}

func (x *site) state(name string) (health.State, string) {
	x.mu.Lock()
	defer x.mu.Unlock()
	return x.states[health.SNMPPrefix+name], x.causes[health.SNMPPrefix+name]
}

func (x *site) devices() (list []inventory.Device) {
	x.t.Helper()
	if err := x.s.Update(x.t.Context(), func(tx *sql.Tx) (err error) {
		list, err = inventory.Read(x.t.Context(), tx, inventory.Freshness{Now: time.Now(), RecentAfter: 15 * time.Minute})
		return err
	}); err != nil {
		x.t.Fatal(err)
	}
	return list
}

// working is a switch started a day ago, whose traffic is steady.
func working(origin time.Time) *reading {
	up := time.Since(origin) + 24*time.Hour
	n := uint64(up / time.Second)
	one := port{index: 1, name: "Gi0/1", kind: 6, mac: card1, status: "up", speed: 1e9, wide: true}
	one.counters = [6]*uint64{u(1000 * n), u(2000 * n), u(n), u(0), u(0), u(0)}
	idle := port{index: 2, name: "Gi0/2", kind: 6, mac: card2, status: "down"}
	loop := port{index: 3, name: "lo", kind: kindLoopback, status: "up"}
	return &reading{at: time.Now(), uptime: uint32(up / tick), name: "sw-1", description: "Synthetic", object: ".1.3.6.1.4.1.9.1.1208", services: 2,
		bridge: base, chassis: chassis{"Synthetic", "SW-48T", "SYNTH0001"}, ports: []port{one, idle, loop}, listed: true}
}

func TestSwitchLife(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		origin := time.Now()
		x := newSite(t, "sw")
		x.answer = func(string) (*reading, error) { return working(origin), nil }
		x.start()
		defer func() { x.stop() }()

		x.wait(time.Minute)
		list, _ := x.take(nil)
		if len(list) != 1 || !list[0].Answered || list[0].ElapsedMS != 0 || len(list[0].Interfaces) != 1 || list[0].Interfaces[0].InOctets != nil {
			t.Fatalf("first sample %+v", list)
		}
		if n := len(x.devices()); n != 0 {
			t.Errorf("%d devices before the LAN was given a chance", n)
		}
		// The ARP answer provoked by the first reading.
		x.Emit(inventory.Observation{Source: "arp", Kind: inventory.Presence, ObservedAt: time.Now(), Segment: "eth0", MAC: card1,
			IPs: []netip.Addr{netip.MustParseAddr("192.168.1.2")}})
		seen := *x.devices()[0].LastSeen
		x.wait(5 * time.Minute)
		list, _ = x.take(nil)
		if len(list) != 1 || list[0].ElapsedMS != 300000 || list[0].Restarted || list[0].MAC != card1 {
			t.Fatalf("second sample %+v", list)
		}
		if p := list[0].Interfaces[0]; *p.InOctets != 300000 || *p.OutOctets != 600000 || *p.InErrors != 300 || *p.OutErrors != 0 || p.SpeedBPS != 1e9 {
			t.Errorf("traffic %+v", p)
		}
		devices := x.devices()
		if len(devices) != 1 {
			t.Fatalf("%d devices, want the switch alone", len(devices))
		}
		d := devices[0]
		if d.Type != inventory.TypeSwitch || d.Attributes[inventory.AttrVendor].Value != "Synthetic" || d.Attributes[inventory.AttrModel].Value != "SW-48T" ||
			d.Attributes[inventory.AttrName].Value != "sw-1" || d.Attributes[inventory.AttrSerial].Value != "SYNTH0001" {
			t.Errorf("device %+v", d)
		}
		if !d.LastSeen.Equal(seen) || d.DocumentedAt == nil {
			t.Error("an SNMP answer was taken for a presence")
		}

		// A port comes up, another number is given to other hardware.
		x.take(func(string) (*reading, error) {
			r := working(origin)
			r.ports[1].status = "up"
			r.ports[0].mac, r.ports[1].mac = card2, card1
			return r, nil
		})
		x.wait(5 * time.Minute)
		list, _ = x.take(nil)
		if p := list[0].Interfaces; len(p) != 2 || p[1].Status != "up" || p[1].Index != 2 || p[0].InOctets != nil {
			t.Errorf("ports %+v", p)
		}

		// A restart: nothing can be compared, then everything again.
		restart := time.Now().Add(24*time.Hour + time.Minute)
		x.take(func(string) (*reading, error) { return working(restart), nil })
		x.wait(5 * time.Minute)
		list, _ = x.take(nil)
		if !list[0].Restarted || list[0].ElapsedMS != 0 || list[0].Interfaces[0].InOctets != nil {
			t.Errorf("restart %+v", list[0])
		}
		x.wait(5 * time.Minute)
		if list, _ = x.take(nil); list[0].Restarted || *list[0].Interfaces[0].InOctets != 300000 {
			t.Errorf("after the restart %+v", list[0])
		}

		// An outage: it is measured, and the next comparison covers it.
		x.take(func(string) (*reading, error) {
			return nil, failure{health.Unreachable, causeTimeout, "aucune réponse", false}
		})
		x.wait(10 * time.Minute)
		if state, _ := x.state("sw"); state != health.Unreachable {
			t.Errorf("state %s during the outage", state)
		}
		list, _ = x.take(func(string) (*reading, error) { return working(restart), nil })
		if len(list) != 2 || list[0].Answered || list[0].Cause != causeTimeout || list[0].MAC != card1 {
			t.Errorf("outage %+v", list)
		}
		x.wait(5 * time.Minute)
		if list, _ = x.take(nil); len(list) != 1 || list[0].ElapsedMS != 900000 || list[0].Restarted {
			t.Errorf("after the outage %+v", list)
		}
		if state, _ := x.state("sw"); state != health.Healthy || len(x.devices()) != 1 {
			t.Errorf("state %s, %d devices", state, len(x.devices()))
		}
	})
}

func TestRefusedAccount(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		origin := time.Now()
		x := newSite(t, "bad", "good")
		denied := failure{health.Denied, causeDenied, "mot de passe refusé", true}
		x.answer = func(name string) (*reading, error) {
			if name == "bad" {
				return nil, denied
			}
			return working(origin), nil
		}
		x.start()
		defer func() { x.stop() }()
		x.wait(23 * time.Hour)
		_, reads := x.take(nil)
		if state, _ := x.state("bad"); reads["bad"] != 1 || state != health.Denied {
			t.Errorf("%d attempts, %s", reads["bad"], state)
		}
		if reads["good"] < 270 {
			t.Errorf("the other device was read %d times", reads["good"])
		}
		x.wait(2 * time.Hour)
		if _, reads = x.take(nil); reads["bad"] != 1 {
			t.Errorf("%d attempts after a day", reads["bad"])
		}
		x.take(func(string) (*reading, error) { return working(origin), nil })
		x.secret(x.Targets[0].CommunityFile, "renewed")
		x.wait(6 * time.Minute)
		if state, _ := x.state("bad"); state != health.Healthy {
			t.Errorf("%s after the renewal", state)
		}
		if strings.Contains(x.log.String(), "synthetic") || strings.Contains(x.log.String(), "renewed") {
			t.Error("a secret was logged")
		}
	})
}

// A starting device may refuse an account that it does not know yet.
func TestRefusedAfterSuccess(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		origin := time.Now()
		x := newSite(t, "sw")
		x.answer = func(string) (*reading, error) { return working(origin), nil }
		x.start()
		defer func() { x.stop() }()
		x.wait(time.Minute)
		x.take(func(string) (*reading, error) {
			return nil, failure{health.Denied, causeDenied, "compte inconnu", true}
		})
		x.wait(5 * time.Minute)
		if _, reads := x.take(func(string) (*reading, error) { return working(origin), nil }); reads["sw"] != 1 {
			t.Errorf("%d attempts", reads["sw"])
		}
		x.wait(50 * time.Minute)
		if _, reads := x.take(nil); reads["sw"] != 0 {
			t.Errorf("%d attempts within the hour", reads["sw"])
		}
		x.wait(15 * time.Minute)
		if state, _ := x.state("sw"); state != health.Healthy {
			t.Errorf("%s after an hour", state)
		}
	})
}

func TestSilentDevice(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		x := newSite(t, "sw")
		x.answer = func(string) (*reading, error) {
			return nil, failure{health.Unreachable, causeTimeout, "aucune réponse", false}
		}
		x.start()
		defer func() { x.stop() }()
		x.wait(24 * time.Hour)
		if _, reads := x.take(nil); reads["sw"] < 24 || reads["sw"] > 30 {
			t.Errorf("%d attempts in a day at a device that never answered", reads["sw"])
		}
	})
}

// One slow device must not delay the others, nor all be read at once.
func TestParallelReadings(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		origin := time.Now()
		x := newSite(t, "a", "b", "c", "d", "e", "f", "g", "h")
		x.takes = 20 * time.Second
		x.answer = func(string) (*reading, error) { return working(origin), nil }
		x.start()
		x.wait(time.Hour)
		if x.told != len(x.Targets) {
			t.Errorf("devices described %d times in an hour", x.told)
		}
		_, reads := x.take(nil)
		for _, target := range x.Targets {
			if n := reads[target.Name]; n < 11 || n > 13 {
				t.Errorf("%s was read %d times in an hour", target.Name, n)
			}
		}
		if x.most != parallel {
			t.Errorf("up to %d readings at once", x.most)
		}
		x.stop() // waits for the readings in progress
	})
}

func TestIncompleteReadings(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		origin := time.Now()
		x := newSite(t, "sw")
		x.answer = func(string) (*reading, error) { return working(origin), nil }
		x.start()
		defer func() { x.stop() }()
		x.wait(6 * time.Minute)
		x.Emit(inventory.Observation{Source: "arp", Kind: inventory.Presence, ObservedAt: time.Now(), Segment: "eth0", MAC: other,
			IPs: []netip.Addr{netip.MustParseAddr("192.168.1.2")}})
		x.take(func(string) (*reading, error) {
			r := working(origin)
			r.ports, r.bridge, r.name, r.listed = nil, "", "interrupted", false
			return r, partial(failure{health.Unreachable, causeTimeout, "aucune réponse", false})
		})
		x.wait(5 * time.Minute)
		if state, cause := x.state("sw"); state != health.Partial || !strings.Contains(cause, "incomplète") {
			t.Errorf("%s, %s", state, cause)
		}
		for _, d := range x.devices() {
			if d.Attributes[inventory.AttrName].Value == "interrupted" {
				t.Error("an incomplete reading identified a device")
			}
		}
		x.take(func(string) (*reading, error) { return working(origin), nil })
		x.wait(5 * time.Minute)
		if list, _ := x.take(nil); list[0].ElapsedMS != 600000 || *list[0].Interfaces[0].InOctets != 600000 {
			t.Errorf("after an interruption: %+v", list[0])
		}
		x.take(func(string) (*reading, error) {
			r := working(origin)
			r.ports, r.missing = nil, []string{"interfaces"}
			return r, nil
		})
		x.wait(5 * time.Minute)
		if state, cause := x.state("sw"); state != health.Partial || !strings.Contains(cause, "objets absents") {
			t.Errorf("%s, %s", state, cause)
		}
		x.take(func(string) (*reading, error) { return nil, errors.New("unexpected") })
		x.wait(5 * time.Minute) // must not panic
	})
}
