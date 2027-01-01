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
	"slices"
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
		Last: func(ctx context.Context) (last map[string]measure.Sample, err error) {
			err = x.s.Update(ctx, func(tx *sql.Tx) error { last, err = measure.LatestAnswers(ctx, tx); return err })
			return last, err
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
func (x *site) Measure(measure.Record)    {}
func (x *site) Download(measure.Download) {}
func (x *site) Sample(s measure.Sample) {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.samples = append(x.samples, s)
	if err := x.s.Update(x.t.Context(), func(tx *sql.Tx) error { return measure.SaveSamples(x.t.Context(), tx, []measure.Sample{s}) }); err != nil {
		x.t.Error(err)
	}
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
			return nil, failure{health.Unreachable, health.CauseTimeout, "no answer", false}
		})
		x.wait(10 * time.Minute)
		if state, _ := x.state("sw"); state != health.Unreachable {
			t.Errorf("state %s during the outage", state)
		}
		list, _ = x.take(func(string) (*reading, error) { return working(restart), nil })
		if len(list) != 2 || list[0].Answered || list[0].Cause != health.CauseTimeout || list[0].MAC != card1 {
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
		denied := failure{health.Denied, health.CauseCredentials, "password refused", true}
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
			return nil, failure{health.Denied, health.CauseCredentials, "account unknown", true}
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
			return nil, failure{health.Unreachable, health.CauseTimeout, "no answer", false}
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
			return r, partial(failure{health.Unreachable, health.CauseTimeout, "no answer", false})
		})
		x.wait(5 * time.Minute)
		if state, cause := x.state("sw"); state != health.Partial || !strings.Contains(cause, "incomplete") {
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
		if state, cause := x.state("sw"); state != health.Partial || !strings.Contains(cause, "missing objects") {
			t.Errorf("%s, %s", state, cause)
		}
		x.take(func(string) (*reading, error) { return nil, errors.New("unexpected") })
		x.wait(5 * time.Minute) // must not panic
	})
}

// Two switches and a router describe what is around them.
func TestTablesLife(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const card3, private = "00:1b:54:00:00:03", "02:00:00:00:00:07"
		origin := time.Now()
		x := newSite(t, "sw", "sw-2")
		x.Excluded = func(netip.Addr) bool { return false }
		x.Host = []string{"00:11:22:00:00:ff"}
		for i := range x.Targets {
			x.Targets[i].Tables = true
		}
		x.answer = func(name string) (*reading, error) {
			r := working(origin)
			if name == "sw-2" {
				r.bridge, r.chassis = "00:1b:54:00:01:00", chassis{}
				r.ports = r.ports[:1]
				r.ports[0].mac = card3
			}
			return r, nil
		}
		var reads []time.Duration
		var failing error
		moved := false
		x.queryTables = func(_ context.Context, target Target, _ credentials, ports []port) (*tables, error) {
			x.mu.Lock()
			defer x.mu.Unlock()
			if target.Name != "sw" {
				return &tables{forwarding: true}, nil
			}
			if len(ports) != 3 {
				t.Errorf("%d ports", len(ports))
			}
			reads = append(reads, time.Since(origin))
			r := &tables{forwarding: true, learned: []learned{{phone, 1, 10}, {x.Host[0], 1, 0}, {private, 1, 0}, {card3, 2, 0}, {far, 2, 0}, {card1, 1, 0}},
				neighbors: []neighbor{{netip.MustParseAddr("192.168.1.20"), phone}}}
			if moved {
				r.learned[0].vlan = 20
			}
			return r, failing
		}
		done := func() []time.Duration {
			x.mu.Lock()
			defer x.mu.Unlock()
			return slices.Clone(reads)
		}
		x.start()
		defer func() { x.stop() }()

		// The telephone is on the LAN; the private card is on two segments.
		see := func(segment, mac, ip string) {
			x.Emit(inventory.Observation{Source: "arp", Kind: inventory.Presence, ObservedAt: time.Now(), Segment: segment, MAC: mac, IPs: []netip.Addr{netip.MustParseAddr(ip)}})
		}
		see("eth0", phone, "192.168.1.99")
		see("eth0", private, "192.168.1.30")
		see("eth1", private, "192.168.2.30")
		seen := time.Now().UTC()
		x.wait(time.Minute)
		if at := done(); len(at) != 0 {
			t.Fatalf("tables read at %s, before the other switches are known", at)
		}
		x.wait(5 * time.Minute)
		if at := done(); len(at) != 1 {
			t.Fatalf("tables read at %s", at)
		}
		find := func(mac string) (out []inventory.Device) {
			for _, d := range x.devices() {
				if len(d.Interfaces) != 1 {
					t.Errorf("merged: %+v", d.Interfaces)
				}
				if d.Interfaces[0].MAC == mac {
					out = append(out, d)
				}
			}
			return out
		}
		list := find(phone)
		if len(list) != 1 {
			t.Fatalf("%d telephones", len(list))
		}
		d := list[0]
		if d.Attributes[inventory.AttrSwitchPort].Value != "sw Gi0/1" || d.Attributes[inventory.AttrVLAN].Value != "10" || d.Attributes[inventory.AttrNeighborIPs].Value != "192.168.1.20" {
			t.Errorf("telephone %+v", d.Attributes)
		}
		if !d.LastSeen.Equal(seen.Truncate(time.Millisecond)) || len(d.Addresses) != 1 || d.Addresses[0].IP != "192.168.1.99" {
			t.Errorf("a table counted as a presence: %s, %+v", d.LastSeen, d.Addresses)
		}
		if list = find(far); len(list) != 1 || list[0].State != inventory.StateExternal || list[0].Attributes[inventory.AttrSwitchPort].Value != "" {
			t.Errorf("device behind the other switch: %+v", list)
		}
		if list = find(x.Host[0]); len(list) != 0 {
			t.Errorf("the probe discovered itself: %+v", list)
		}
		if list = find(private); len(list) != 2 || list[0].Attributes[inventory.AttrSwitchPort].Value+list[1].Attributes[inventory.AttrSwitchPort].Value != "" {
			t.Errorf("private card on two segments: %+v", list)
		}
		if state, cause := x.state("sw"); state != health.Healthy {
			t.Errorf("%s, %s", state, cause)
		}

		// The same tables are not written again, until six hours later.
		documented := *find(phone)[0].DocumentedAt
		x.wait(3 * time.Hour)
		if at := done(); len(at) != 7 {
			t.Errorf("%d reads of the tables in three hours: %s", len(at), at)
		}
		if at := find(phone)[0].DocumentedAt; !at.Equal(documented) {
			t.Errorf("written again at %s", at)
		}
		x.mu.Lock()
		moved, failing = true, failure{health.Partial, health.CauseLimit, "incomplete tables", false}
		x.mu.Unlock()
		x.wait(31 * time.Minute)
		if d := find(phone)[0]; d.Attributes[inventory.AttrVLAN].Value != "20" || !d.DocumentedAt.After(documented) {
			t.Errorf("change not written: %+v", d.Attributes[inventory.AttrVLAN])
		}
		// Reported until the tables are complete again, without hiding the counters.
		if state, cause := x.state("sw"); state != health.Partial || cause != "incomplete tables" {
			t.Errorf("%s, %s", state, cause)
		}
		x.mu.Lock()
		failing = nil
		x.mu.Unlock()
		documented = *find(phone)[0].DocumentedAt
		x.wait(6*time.Hour + 31*time.Minute)
		if state, _ := x.state("sw"); state != health.Healthy {
			t.Errorf("%s after a complete read", state)
		}
		if !find(phone)[0].DocumentedAt.After(documented) {
			t.Error("never confirmed")
		}
	})
}

// Without the option, nothing is asked about the other devices.
func TestTablesDisabled(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		origin := time.Now()
		x := newSite(t, "sw")
		x.answer = func(string) (*reading, error) { return working(origin), nil }
		x.queryTables = func(context.Context, Target, credentials, []port) (*tables, error) {
			t.Error("tables read")
			return nil, nil
		}
		x.start()
		defer func() { x.stop() }()
		x.wait(time.Hour)
	})
}

// A replaced printer is described again at once.
func TestProfileChange(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		origin := time.Now()
		x := newSite(t, "sw")
		answer := func(model string) func(string) (*reading, error) {
			return func(string) (*reading, error) {
				r := working(origin)
				r.product.model = model
				return r, nil
			}
		}
		x.answer = answer("A")
		x.start()
		defer func() { x.stop() }()
		x.wait(time.Hour)
		x.take(answer("B"))
		x.wait(5 * time.Minute)
		if x.told != 2 {
			t.Errorf("described %d times", x.told)
		}
	})
}

func TestProfileIdentity(t *testing.T) {
	r := working(time.Now())
	r.profile, r.product = inventory.ProfileUPS, chassis{"Maker", "UPS 1500", "UPS0001"}
	r.chassis.serial = ""
	r.ups = &measure.UPS{Output: "battery"}
	got := make(map[string]string)
	for _, a := range r.observation().Attributes {
		got[a.Name] = a.Value + "/" + a.Rule
	}
	if got[inventory.AttrSNMPProfile] != "ups/snmp-profile" || got[inventory.AttrModel] != "SW-48T/snmp-chassis" || got[inventory.AttrSerial] != "UPS0001/snmp-profile" {
		t.Errorf("identity %q", got)
	}
	d := device{Target: Target{Address: netip.MustParseAddrPort("192.168.1.2:161")}}
	if s := d.sample(r.at, r, ""); s.UPS != r.ups || s.Printer != nil {
		t.Errorf("sample %+v", s)
	}
}

func TestRestartedSince(t *testing.T) {
	at := time.Unix(1e9, 0)
	tests := []struct {
		name   string
		before int64  // seconds
		after  uint32 // hundredths
		gap    time.Duration
		want   bool
	}{
		{"restarted", 148566, 8650600, 4 * time.Minute, true},
		{"restarted, date set back", 148566, 8650600, -48 * time.Hour, true},
		{"the probe alone restarted", 94846, 9487800, 33 * time.Second, false},
		{"the probe alone restarted, date set forward", 1000, 110000, 48 * time.Hour, false},
		{"497 days", 42949572, 20000, 5 * time.Minute, false},
		{"497 days or a restart", 42949572, 5000, 5 * time.Minute, false},
	}
	for _, test := range tests {
		if got := restartedSince(measure.Sample{At: at, Uptime: test.before}, &reading{at: at.Add(test.gap), uptime: test.after}); got != test.want {
			t.Errorf("%s: got %v", test.name, got)
		}
	}
}

// A device that restarts while the probe is stopped, e.g. by the same power
// cut. The last reading before the stop had no answer.
func TestRestartBetweenTwoRuns(t *testing.T) {
	for name, test := range map[string]struct {
		later   time.Duration // start of the device, after the first one
		address string
		want    bool
	}{
		"device restarted":    {24*time.Hour + 5*time.Minute, "192.168.1.2:161", true},
		"probe alone":         {0, "192.168.1.2:161", false},
		"other device by now": {24*time.Hour + 5*time.Minute, "192.168.1.3:161", false},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				origin := time.Now()
				x := newSite(t, "sw")
				defer x.s.Close()
				run := func(d time.Duration) {
					ctx, cancel := context.WithCancel(t.Context())
					done := make(chan struct{})
					go func() { x.Run(ctx, x); close(done) }()
					x.wait(d)
					cancel()
					<-done
				}
				x.answer = func(string) (*reading, error) { return working(origin), nil }
				run(6 * time.Minute)
				x.take(func(string) (*reading, error) {
					return nil, failure{health.Unreachable, health.CauseTimeout, "no answer", false}
				})
				run(time.Minute)
				x.take(func(string) (*reading, error) { return working(origin.Add(test.later)), nil })
				x.Targets[0].Address = netip.MustParseAddrPort(test.address)
				run(6 * time.Minute)
				list, _ := x.take(nil)
				if len(list) != 2 || list[0].Restarted != test.want || list[0].ElapsedMS != 0 || list[0].Interfaces[0].InOctets != nil ||
					list[1].Restarted || list[1].ElapsedMS != 300000 {
					t.Errorf("samples %+v", list)
				}
			})
		})
	}
}
