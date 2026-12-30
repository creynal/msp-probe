package leases

import (
	"context"
	"database/sql"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/creynal/msp-probe/internal/health"
	"github.com/creynal/msp-probe/internal/inventory"
	"github.com/creynal/msp-probe/internal/measure"
	"github.com/creynal/msp-probe/internal/store"
)

// office is a real inventory fed by a collector. Its lock protects what the
// collector and the test share.
type office struct {
	Collector
	t      *testing.T
	s      *store.Store
	mu     sync.Mutex
	log    strings.Builder
	writes int
	state  health.State
	cause  string
	stop   func()
}

func (o *office) Write(p []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.log.Write(p)
}
func (o *office) Measure(measure.Record)    {}
func (o *office) Sample(measure.Sample)     {}
func (o *office) Download(measure.Download) {}
func (o *office) Emit(v inventory.Observation) {
	o.mu.Lock()
	o.writes++
	o.mu.Unlock()
	o.apply(v)
}
func (o *office) Report(name string, state health.State, err error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.state, o.cause = health.Healthy, ""; err != nil {
		o.state, o.cause = state, health.CodeOf(err)+": "+err.Error()
	}
	if name != health.DHCPWindows {
		o.t.Errorf("report of %q", name)
	}
}

func (o *office) apply(v inventory.Observation) {
	if err := o.s.Update(context.Background(), func(tx *sql.Tx) error { _, err := inventory.Apply(context.Background(), tx, v); return err }); err != nil {
		o.t.Error(err)
	}
}

func (o *office) devices() []inventory.Device {
	o.t.Helper()
	var list []inventory.Device
	if err := o.s.Update(context.Background(), func(tx *sql.Tx) (err error) {
		list, err = inventory.Read(context.Background(), tx, inventory.Freshness{Now: time.Now(), RecentAfter: 15 * time.Minute})
		return err
	}); err != nil {
		o.t.Fatal(err)
	}
	return list
}

func (o *office) device(mac string) *inventory.Device {
	o.t.Helper()
	var found *inventory.Device
	for _, d := range o.devices() {
		if slices.ContainsFunc(d.Interfaces, func(i inventory.Interface) bool { return i.MAC == mac }) {
			if found != nil {
				o.t.Errorf("%s: several devices", mac)
			}
			found = &d
		}
	}
	return found
}

// export replaces the file as the RMM should.
func (o *office) export(text string) {
	o.t.Helper()
	if err := os.WriteFile(o.File+".new", []byte(text), 0o600); err != nil {
		o.t.Fatal(err)
	}
	if err := os.Rename(o.File+".new", o.File); err != nil {
		o.t.Fatal(err)
	}
}

// after lets time pass, then returns what was reported and written since.
func (o *office) after(d time.Duration) (state health.State, cause string, writes int) {
	time.Sleep(d)
	synctest.Wait()
	o.mu.Lock()
	defer o.mu.Unlock()
	state, cause, writes = o.state, o.cause, o.writes
	o.writes = 0
	return
}

// inOffice runs a test from the date of the export of reference.
func inOffice(t *testing.T, test func(t *testing.T, o *office)) {
	synctest.Test(t, func(t *testing.T) {
		time.Sleep(time.Until(exported))
		dir := t.TempDir()
		o := &office{t: t}
		var err error
		if o.s, err = store.Open(t.Context(), filepath.Join(dir, "state"), time.Now); err != nil {
			t.Fatal(err)
		}
		o.Collector = Collector{File: filepath.Join(dir, "leases.csv"), Scopes: site, MaxAge: 24 * time.Hour,
			Excluded: func(ip netip.Addr) bool { return ip == netip.MustParseAddr("192.168.1.250") }, Host: []string{"00:11:22:00:00:fe"},
			Known: func(ctx context.Context) (list []inventory.Location, err error) {
				err = o.s.Update(ctx, func(tx *sql.Tx) error { list, err = inventory.Locations(ctx, tx); return err })
				return list, err
			},
			Now: time.Now, Log: slog.New(slog.NewTextHandler(o, nil))}
		test(t, o)
		if o.stop != nil {
			o.stop()
		}
		if err := o.s.Close(); err != nil {
			t.Fatal(err)
		}
	})
}

func (o *office) start() {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { o.Run(ctx, o); close(done) }()
	o.stop = func() { cancel(); <-done }
}

func seen(source, segment, mac, ip string, attributes ...inventory.Attribute) inventory.Observation {
	return inventory.Observation{Source: source, Kind: inventory.Presence, ObservedAt: time.Now().UTC(), Segment: segment, MAC: mac,
		IPs: []netip.Addr{netip.MustParseAddr(ip)}, Attributes: attributes}
}

func value(d *inventory.Device, name string) string {
	if d == nil {
		return "no device"
	}
	return d.Attributes[name].Value
}

func TestImport(t *testing.T) {
	inOffice(t, func(t *testing.T, o *office) {
		data, err := os.ReadFile("../../testdata/dhcp-windows/leases.csv")
		if err != nil {
			t.Fatal(err)
		}
		// Heard on the LAN with another address than the lease.
		o.apply(seen("mdns", "eth0", "00:11:22:00:00:10", "192.168.1.99", inventory.Attribute{Name: inventory.AttrName, Value: "pc-annonce", Confidence: inventory.Low, Rule: "x"}))
		o.apply(seen("arp", "eth0", "02:11:22:00:00:40", "192.168.1.40"))
		o.export(string(data) + row("192.168.1.70", "00-11-22-00-00-FE", "sonde"))
		o.start()
		if state, cause, writes := o.after(time.Minute); state != health.Healthy || writes != 4 {
			t.Fatalf("%s, %s, %d writes", state, cause, writes)
		}
		if n := len(o.devices()); n != 4 {
			t.Errorf("%d devices, want 4", n)
		}

		// Known on the LAN: the lease neither moves nor confirms it.
		d := o.device("00:11:22:00:00:10")
		if len(d.Addresses) != 1 || d.Addresses[0].IP != "192.168.1.99" || !d.LastSeen.Equal(exported) || !d.DocumentedAt.Equal(exported) ||
			value(d, inventory.AttrDHCPLease) != "192.168.1.10" || d.Attributes[inventory.AttrName].Conflicts == nil {
			t.Errorf("known device: %+v", d)
		}
		// Only leased: no presence, no address in use, not a new device.
		d = o.device("00:11:22:00:00:20")
		if d.State != inventory.StateExternal || d.LastSeen != nil || len(d.Addresses) != 0 || value(d, inventory.AttrName) != "imprimante, accueil" ||
			d.Attributes[inventory.AttrName].Confidence != inventory.Low || d.Type != inventory.TypeUnknown {
			t.Errorf("leased device: %+v", d)
		}
		events := 0
		if err := o.s.Update(t.Context(), func(tx *sql.Tx) error { return tx.QueryRow("SELECT count(*) FROM events").Scan(&events) }); err != nil || events != 2 {
			t.Errorf("%d events, want those of the LAN: %v", events, err)
		}
		// A private address counts where it was seen.
		if d := o.device("02:11:22:00:00:40"); value(d, inventory.AttrDHCPLease) != "192.168.1.40" || d.LastSeen == nil {
			t.Errorf("private address: %+v", d)
		}
		if strings.Contains(o.log.String(), "pc-") || strings.Contains(o.log.String(), "192.168") {
			t.Errorf("log names devices: %s", o.log.String())
		}
		if !strings.Contains(o.log.String(), "devices=4 expired=1 off_site=1 without_mac=1 unknown_private_mac=1") {
			t.Errorf("log = %s", o.log.String())
		}

		// The same file again writes nothing, until the unknown one is seen.
		if _, _, writes := o.after(2 * time.Hour); writes != 0 {
			t.Errorf("%d writes for the same file", writes)
		}
		o.apply(seen("arp", "eth0", "02:11:22:00:00:41", "192.168.1.41"))
		if _, _, writes := o.after(6 * time.Minute); writes != 1 || value(o.device("02:11:22:00:00:41"), inventory.AttrDHCPLease) != "192.168.1.41" {
			t.Errorf("%d writes once located", writes)
		}
		if n := strings.Count(o.log.String(), "imported"); n != 1 {
			t.Errorf("import logged %d times", n)
		}
	})
}

func dated(text string, at time.Time) string {
	return strings.ReplaceAll(text, "2026-01-02T08:00:00Z", at.UTC().Format(timeFormat))
}

func TestSourcesInConflict(t *testing.T) {
	inOffice(t, func(t *testing.T, o *office) {
		const mac = "00:11:22:00:00:10"
		lease := func(ip string) inventory.Observation {
			v := seen("dhcp", "", mac, ip, inventory.Attribute{Name: inventory.AttrDHCPLease, Value: ip, Confidence: inventory.Medium, Rule: "dhcp-ack"})
			v.Kind, v.IPs = inventory.Documentary, nil
			return v
		}
		retained := func(name, want string, conflicts ...string) {
			t.Helper()
			var got []string
			d := o.device(mac)
			for _, c := range d.Attributes[name].Conflicts {
				got = append(got, c.Value)
			}
			slices.Sort(got)
			if value(d, name) != want || !slices.Equal(got, conflicts) {
				t.Errorf("%s = %q against %q, want %q against %q", name, value(d, name), got, want, conflicts)
			}
		}
		o.apply(lease("192.168.1.11"))
		o.apply(seen("dhcp", "eth0", mac, "192.168.1.11", inventory.Attribute{Name: inventory.AttrName, Value: "announced", Confidence: inventory.Medium, Rule: "x"}))
		time.Sleep(time.Hour)
		text := header + row("192.168.1.10", "00-11-22-00-00-10", "exported")
		o.export(dated(text, time.Now()))
		o.start()
		o.after(time.Minute)
		retained(inventory.AttrDHCPLease, "192.168.1.10", "192.168.1.11") // the latest grant
		retained(inventory.AttrName, "announced", "exported")             // the most direct source

		// A grant heard after the export prevails, even once it is read again.
		o.apply(lease("192.168.1.12"))
		o.after(time.Hour)
		retained(inventory.AttrDHCPLease, "192.168.1.12", "192.168.1.10")

		// The directory is the most reliable, and a name merges nothing.
		o.apply(inventory.Observation{Source: inventory.SourceDirectory, Kind: inventory.Documentary, ObservedAt: time.Now().UTC(),
			ExternalIDs: []inventory.ExternalID{{Kind: inventory.IDDirectory, Value: "guid"}},
			Attributes:  []inventory.Attribute{{Name: inventory.AttrName, Value: "exported", Confidence: inventory.High, Rule: "x"}}})
		o.export(dated(text, time.Now()))
		o.after(time.Hour)
		if n := len(o.devices()); n != 2 {
			t.Errorf("%d devices, want 2", n)
		}

		// A new lease replaces the previous one of the same source.
		o.export(dated(header+row("192.168.1.13", "00-11-22-00-00-10", "exported"), time.Now()))
		o.after(time.Hour)
		retained(inventory.AttrDHCPLease, "192.168.1.13", "192.168.1.12")

		// The address of a departed device goes to another one: two devices.
		o.export(dated(header+row("192.168.1.13", "00-11-22-00-00-14", "exported"), time.Now()))
		o.after(time.Hour)
		if d := o.device("00:11:22:00:00:14"); len(o.devices()) != 3 || value(d, inventory.AttrDHCPLease) != "192.168.1.13" {
			t.Errorf("recycled address: %+v", d)
		}
	})
}

// A client may hold a lease in two networks; both are shown.
func TestTwoLeases(t *testing.T) {
	inOffice(t, func(t *testing.T, o *office) {
		o.Scopes = append(o.Scopes, netip.MustParsePrefix("192.168.2.0/24"))
		o.export(header + row("192.168.1.10", "00-11-22-00-00-10", "a") + row("192.168.2.10", "00-11-22-00-00-10", "a"))
		o.start()
		_, _, writes := o.after(time.Minute)
		v := o.device("00:11:22:00:00:10").Attributes[inventory.AttrDHCPLease]
		if writes != 1 || v.Value != "192.168.1.10" || len(v.Conflicts) != 1 || v.Conflicts[0].Value != "192.168.2.10" {
			t.Errorf("%d writes, %+v", writes, v)
		}
	})
}

// A private address seen on two segments could be two devices.
func TestAmbiguousPrivateAddress(t *testing.T) {
	inOffice(t, func(t *testing.T, o *office) {
		o.apply(seen("arp", "eth0", "02:11:22:00:00:40", "192.168.1.40"))
		o.apply(seen("arp", "eth1", "02:11:22:00:00:40", "192.168.2.40"))
		o.export(header + row("192.168.1.40", "02-11-22-00-00-40", "a"))
		o.start()
		if state, _, writes := o.after(time.Minute); state != health.Healthy || writes != 0 || len(o.devices()) != 2 {
			t.Errorf("%s, %d writes", state, writes)
		}
	})
}

func TestWear(t *testing.T) {
	inOffice(t, func(t *testing.T, o *office) {
		text := header + row("192.168.1.10", "00-11-22-00-00-10", "a")
		o.export(text)
		o.start()
		total := 0
		for range 12 { // an identical export every hour
			_, _, writes := o.after(time.Hour)
			total += writes
			o.export(dated(text, time.Now()))
		}
		if total != 2 {
			t.Errorf("%d writes in 12 h, want 2", total)
		}
	})
}

func TestFailures(t *testing.T) {
	inOffice(t, func(t *testing.T, o *office) {
		good := header + row("192.168.1.10", "00-11-22-00-00-10", "a")
		o.start()
		want := func(state health.State, cause string, devices int) {
			t.Helper()
			s, c, _ := o.after(6 * time.Minute)
			if s != state || !strings.Contains(c, cause) || strings.Contains(c, o.File) || len(o.devices()) != devices {
				t.Errorf("%s, %q, %d devices, want %s, %q, %d", s, c, len(o.devices()), state, cause, devices)
			}
		}
		if state, _, _ := o.after(startDelay - time.Second); state != "" {
			t.Errorf("read after a second: %s", state)
		}
		want(health.Unreachable, "file: file missing", 0)
		o.export(strings.TrimPrefix(good, "IPAddress"))
		want(health.Partial, "file: file refused: unexpected first line, expected columns", 0)
		o.export(dated(good, exported.Add(-24*time.Hour))) // a few minutes too old by now
		want(health.Partial, "outdated: ", 0)
		o.export(good)
		if err := os.Chmod(o.File, 0o602); err != nil {
			t.Fatal(err)
		}
		want(health.Unreachable, "every account", 0)
		if err := os.Chmod(o.File, 0); err != nil {
			t.Fatal(err)
		}
		if os.Getuid() != 0 {
			want(health.Denied, "file: file not readable", 0)
		}
		o.export(good + "x\n")
		want(health.Partial, "incomplete: 1 lines refused, including line 3", 1)
		o.export(good)
		want(health.Healthy, "", 1)
		if err := os.Remove(o.File); err != nil {
			t.Fatal(err)
		}
		want(health.Unreachable, "file: file missing", 1) // nothing is forgotten
		o.after(3 * time.Hour)
		if n := strings.Count(o.log.String(), "cause=\"file missing\""); n != 2 {
			t.Errorf("outage logged %d times, want once each", n)
		}
		o.export(good)
		if s, c, _ := o.after(25 * time.Hour); s != health.Partial || !strings.Contains(c, "too old") {
			t.Errorf("export not renewed: %s, %s", s, c)
		}
	})
}

func TestCheck(t *testing.T) {
	dir := t.TempDir()
	good, big, fifo := filepath.Join(dir, "good"), filepath.Join(dir, "big"), filepath.Join(dir, "fifo")
	if err := os.WriteFile(good, nil, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(big, nil, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(big, maxFileSize+1); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Check(good); err != nil {
		t.Error(err)
	}
	for _, path := range []string{big, fifo, dir, filepath.Join(dir, "none")} {
		if Check(path) == nil {
			t.Errorf("%s accepted", path)
		}
	}
}
