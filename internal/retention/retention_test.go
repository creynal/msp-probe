package retention

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/creynal/msp-probe/internal/health"
	"github.com/creynal/msp-probe/internal/inventory"
	"github.com/creynal/msp-probe/internal/measure"
	"github.com/creynal/msp-probe/internal/store"
)

const day = 24 * time.Hour

var start = time.Date(2026, 1, 2, 8, 0, 0, 0, time.UTC)

type fixture struct {
	t   *testing.T
	s   *store.Store
	k   *Keeper
	now time.Time
}

func newFixture(t *testing.T) *fixture {
	t.Parallel()
	f := &fixture{t: t, now: start}
	s, err := store.Open(t.Context(), filepath.Join(t.TempDir(), "s"), func() time.Time { return start })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	f.s = s
	f.k = &Keeper{Update: s.Update, MaxBytes: 500e6, Free: func() (int64, error) { return 1 << 40, nil },
		Now: func() time.Time { return f.now }, Log: slog.New(slog.DiscardHandler)}
	return f
}

func (f *fixture) update(fn func(tx *sql.Tx) error) {
	f.t.Helper()
	if err := f.s.Update(f.t.Context(), fn); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) exec(query string, args ...any) {
	f.t.Helper()
	f.update(func(tx *sql.Tx) error { _, err := tx.Exec(query, args...); return err })
}

func (f *fixture) count(query string) (n int) {
	f.t.Helper()
	f.update(func(tx *sql.Tx) error { return tx.QueryRow("SELECT count(*) FROM " + query).Scan(&n) })
	return n
}

func (f *fixture) seen(at time.Time, mac byte, ip, name string) {
	f.t.Helper()
	o := inventory.Observation{Source: "arp", Kind: inventory.Presence, ObservedAt: at, Segment: "eth0", MAC: fmt.Sprintf("00:11:22:00:00:%02x", mac),
		IPs: []netip.Addr{netip.MustParseAddr(ip)}}
	if name != "" {
		o.Attributes = []inventory.Attribute{{Name: inventory.AttrName, Value: name, Confidence: inventory.Medium, Rule: "test"}}
	}
	f.update(func(tx *sql.Tx) error { _, err := inventory.Apply(f.t.Context(), tx, o); return err })
}

func (f *fixture) listened(segment string, from, to time.Time) {
	f.exec("INSERT INTO listened (segment, started_at, ended_at) VALUES (?, ?, ?)", segment, from.UnixMilli(), to.UnixMilli())
}

func (f *fixture) purge() {
	f.t.Helper()
	f.k.next, f.k.steps = time.Time{}, nil
	for first := true; first || f.k.steps != nil; first = false {
		if err := f.k.Save(f.t.Context(), func(*sql.Tx, health.Storage) error { return nil }); err != nil {
			f.t.Fatal(err)
		}
	}
	if f.k.next.IsZero() || f.count("pragma_foreign_key_check") != 0 {
		f.t.Fatal("purge failed")
	}
}

func TestExpired(t *testing.T) {
	f := newFixture(t)
	f.seen(start, 1, "192.168.1.10", "old name")
	f.seen(start.Add(time.Hour), 1, "192.168.1.11", "new name")
	f.seen(start, 2, "192.168.1.20", "silent")
	f.seen(start.Add(9*day), 1, "192.168.1.11", "")
	f.update(func(tx *sql.Tx) error {
		return measure.Save(t.Context(), tx, []measure.Record{
			{Link: "old", Aggregate: measure.Aggregate{Start: start, End: start.Add(measure.Window)}},
			{Link: "new", Aggregate: measure.Aggregate{Start: start.Add(3 * day), End: start.Add(3*day + measure.Window)}}})
	})
	f.update(func(tx *sql.Tx) error { return measure.KeepLocal(t.Context(), tx) })
	f.update(func(tx *sql.Tx) error { // not queued yet: the service was stopped for long
		return measure.Save(t.Context(), tx, []measure.Record{{Link: "waiting", Aggregate: measure.Aggregate{Start: start, End: start.Add(measure.Window)}}})
	})
	f.update(func(tx *sql.Tx) error {
		return measure.SaveSamples(t.Context(), tx, []measure.Sample{{Target: "sw", At: start}, {Target: "sw", At: start.Add(3 * day)}})
	})
	f.update(func(tx *sql.Tx) error {
		return measure.SaveDownloads(t.Context(), tx, []measure.Download{{Target: "a", At: start}, {Target: "a", At: start.Add(3 * day)}})
	})
	f.exec("INSERT INTO outbox (uuid, type, at, data, rejected) VALUES ('a', 'health', ?1, '{}', 'invalid'), ('b', 'health', ?1, '{}', NULL)", start.UnixMilli())

	f.now = start.Add(6 * day)
	f.purge()
	if n := f.count("observations"); n != 3 || f.count("link_metrics") != 3 || f.count("snmp_metrics") != 2 || f.count("throughput_metrics") != 2 || f.count("outbox") != 2 {
		t.Errorf("erased before seven days: %d observations", n)
	}
	f.now = start.Add(9 * day)
	f.purge()
	for query, want := range map[string]int{
		"observations":                                    2, // the last name of each
		"observations WHERE value = 'old name'":           0,
		"device_identifiers WHERE kind = 'ip'":            2,
		"device_identifiers WHERE value = '192.168.1.10'": 0,
		"link_metrics":                                    2,
		"link_metrics WHERE link = 'old'":                 0,
		"snmp_metrics":                                    1,
		"throughput_metrics":                              1,
		"outbox":                                          1, // never an event still waiting
		"losses":                                          0,
	} {
		if n := f.count(query); n != want {
			t.Errorf("%s: %d, want %d", query, n, want)
		}
	}
}

// A device is only forgotten when its absence was really observed.
func TestForget(t *testing.T) {
	for name, tt := range map[string]struct {
		listen func(*fixture)
		age    time.Duration
		want   int
	}{
		"absent":            {func(f *fixture) { f.listened("eth0", f.now.Add(-10*day), f.now) }, 31 * day, 1},
		"recent":            {func(f *fixture) { f.listened("eth0", f.now.Add(-10*day), f.now) }, 29 * day, 2},
		"after a long stop": {func(f *fixture) { f.listened("eth0", f.now.Add(-day), f.now) }, 60 * day, 2},
		"never listened":    {func(f *fixture) {}, 60 * day, 2},
		"other interface": {func(f *fixture) {
			f.listened("eth1", f.now.Add(-10*day), f.now)
		}, 60 * day, 2},
		"one interface unplugged": {func(f *fixture) {
			f.listened("eth0", f.now.Add(-10*day), f.now)
			f.listened("eth1", f.now.Add(-6*day), f.now.Add(-5*day))
		}, 60 * day, 2},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			f.seen(start, 1, "192.168.1.10", "gone")
			f.update(func(tx *sql.Tx) error {
				_, err := tx.Exec("INSERT INTO identification_attempts SELECT id, 'ssh', 0, 'closed' FROM devices")
				return err
			})
			f.now = start.Add(tt.age)
			f.seen(f.now, 2, "192.168.1.20", "present")
			tt.listen(f)
			f.purge()
			if n := f.count("devices"); n != tt.want || f.count("events") != tt.want || f.count("observations") != tt.want || f.count("identification_attempts") != tt.want-1 {
				t.Errorf("%d devices left, want %d", n, tt.want)
			}
		})
	}

	t.Run("identified or not announced", func(t *testing.T) {
		f := newFixture(t)
		f.seen(start, 1, "192.168.1.10", "")
		f.seen(start, 2, "192.168.1.20", "")
		f.exec("INSERT INTO device_identifiers (device_id, kind, scope, value, first_seen, last_seen) VALUES (1, 'ext:ad', '', 'x', 0, 0)")
		f.exec("INSERT INTO sync_state VALUES (1, 'x', 1, 0, 0)") // the second novelty is not queued yet
		f.now = start.Add(60 * day)
		f.listened("eth0", f.now.Add(-10*day), f.now)
		f.purge()
		if n := f.count("devices"); n != 2 {
			t.Errorf("%d devices", n)
		}
		f.exec("UPDATE sync_state SET last_event = 2")
		f.purge()
		if n := f.count("devices"); n != 1 || f.count("events") != 1 {
			t.Errorf("%d devices once announced, want 1", n)
		}
	})

	// A computer deleted from the directory goes, unless the directory
	// itself could not be read.
	for name, tt := range map[string]struct {
		state string
		last  time.Duration // since the last reading
		want  int
	}{
		"deleted from the directory": {"healthy", time.Hour, 1},
		"directory down":             {"unreachable", time.Hour, 2},
		"directory no longer read":   {"healthy", 8 * day, 2},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			for i, at := range []time.Time{start, start.Add(59 * day)} {
				o := inventory.Observation{Source: "ldap", Kind: inventory.Documentary, ObservedAt: at,
					ExternalIDs: []inventory.ExternalID{{Kind: inventory.IDDirectory, Value: fmt.Sprint(i)}}}
				f.update(func(tx *sql.Tx) error { _, err := inventory.Apply(t.Context(), tx, o); return err })
			}
			f.now = start.Add(60 * day)
			f.listened("eth0", f.now.Add(-10*day), f.now)
			f.exec("INSERT INTO collectors (name, state, cause, since, last_success) VALUES ('directory', ?, '', 0, ?)", tt.state, f.now.Add(-tt.last).UnixMilli())
			f.purge()
			if n := f.count("devices"); n != tt.want {
				t.Errorf("%d devices, want %d", n, tt.want)
			}
		})
	}

	// A private address often changes: what it leaves behind goes sooner.
	const private, public = "02:11:22:00:00:01", "00:11:22:00:00:01"
	for name, tt := range map[string]struct {
		macs     []string
		account  bool
		age      time.Duration
		listened time.Duration
		want     int
	}{
		"private, 13 days":               {[]string{private}, false, 13 * day, 10 * day, 1},
		"private, 15 days":               {[]string{private}, false, 15 * day, 10 * day, 0},
		"private, after a long stop":     {[]string{private}, false, 15 * day, day, 1},
		"two private ones, 15 days":      {[]string{private, "06:11:22:00:00:01"}, false, 15 * day, 10 * day, 0},
		"public, 15 days":                {[]string{public}, false, 15 * day, 10 * day, 1},
		"private and public, 15 days":    {[]string{private, public}, false, 15 * day, 10 * day, 1},
		"private and public, 31 days":    {[]string{private, public}, false, 31 * day, 10 * day, 0},
		"private and directory, 15 days": {[]string{private}, true, 15 * day, 10 * day, 1},
		"private and directory, 31 days": {[]string{private}, true, 31 * day, 10 * day, 0},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			f.update(func(tx *sql.Tx) error {
				_, err := inventory.Apply(t.Context(), tx, inventory.Observation{Source: "arp", Kind: inventory.Presence,
					ObservedAt: start, Segment: "eth0", MAC: tt.macs[0]})
				return err
			})
			for _, mac := range tt.macs[1:] {
				scope := "eth0"
				if mac == public {
					scope = ""
				}
				f.exec("INSERT INTO device_identifiers (device_id, kind, scope, value, first_seen, last_seen) VALUES (1, 'mac', ?, ?, ?3, ?3)",
					scope, mac, start.UnixMilli())
			}
			f.now = start.Add(tt.age)
			if tt.account {
				f.exec("INSERT INTO device_identifiers (device_id, kind, scope, value, first_seen, last_seen) VALUES (1, 'ext:ad_object_guid', '', 'x', 0, 0)")
				f.exec("INSERT INTO collectors (name, state, cause, since, last_success) VALUES ('directory', 'healthy', '', 0, ?)", f.now.Add(-time.Hour).UnixMilli())
			}
			f.listened("eth0", f.now.Add(-tt.listened), f.now)
			f.purge()
			if n := f.count("devices"); n != tt.want {
				t.Errorf("%d devices, want %d", n, tt.want)
			}
		})
	}

	t.Run("merged", func(t *testing.T) {
		f := newFixture(t)
		f.seen(start, 1, "192.168.1.10", "")
		f.seen(start, 2, "192.168.1.20", "")
		f.exec("UPDATE devices SET merged_into = 1 WHERE id = 2")
		f.now = start.Add(60 * day)
		f.listened("eth0", f.now.Add(-10*day), f.now)
		f.purge()
		if n := f.count("devices"); n != 0 {
			t.Errorf("%d devices", n)
		}
	})
}

// Changes of private address do not pile up on a device.
func TestFormerPrivateMAC(t *testing.T) {
	f := newFixture(t)
	f.now = start.Add(20 * day)
	f.exec("INSERT INTO devices (id, uuid, first_seen, last_seen) VALUES (1, 'a', ?, ?)", start.UnixMilli(), f.now.UnixMilli())
	for _, c := range []struct {
		scope, mac string
		last       time.Time
	}{
		{"eth0", "02:11:22:00:00:01", start},               // erased
		{"eth0", "02:11:22:00:00:02", start.Add(10 * day)}, // recent enough
		{"eth0", "02:11:22:00:00:03", f.now},
		{"", "00:11:22:00:00:04", start}, // public
	} {
		f.exec("INSERT INTO device_identifiers (device_id, kind, scope, value, first_seen, last_seen) VALUES (1, 'mac', ?, ?, 0, ?)", c.scope, c.mac, c.last.UnixMilli())
	}
	f.purge()
	if f.count("device_identifiers") != 3 || f.count("device_identifiers WHERE value = '02:11:22:00:00:01'") != 0 {
		t.Errorf("%d cards left", f.count("device_identifiers"))
	}
}

func TestLevels(t *testing.T) {
	f := newFixture(t)
	f.k.MaxBytes = auxiliary + 4.4e6
	free := int64(1 << 40)
	var diskErr error
	f.k.Free = func() (int64, error) { return free, diskErr }
	assess := func(want health.Level, disk bool) {
		t.Helper()
		var got health.Storage
		f.update(func(tx *sql.Tx) (err error) { got, err = f.k.assess(t.Context(), tx); return err })
		if got.Level != want || got.DiskFull != disk {
			t.Errorf("level %s, disk %v, want %s, %v (%d of %d)", got.Level, got.DiskFull, want, disk, got.UsedBytes, got.LimitBytes)
		}
	}
	assess(health.LevelNormal, false)
	free = 100 << 20
	assess(health.LevelHigh, true)
	free = 10 << 20
	assess(health.LevelCritical, true)
	diskErr = errors.New("unknown")
	assess(health.LevelNormal, false)

	f.exec("CREATE TABLE filler (v BLOB)")
	f.exec("INSERT INTO filler VALUES (zeroblob(3400000))")
	assess(health.LevelHigh, false)
	f.exec("INSERT INTO filler VALUES (zeroblob(700000))")
	assess(health.LevelCritical, false)
	// The last resort, whatever the code does.
	if err := f.s.Update(t.Context(), func(tx *sql.Tx) error { _, err := tx.Exec("INSERT INTO filler VALUES (zeroblob(1000000))"); return err }); err == nil {
		t.Error("the database grew beyond its limit")
	}
	f.exec("DELETE FROM filler")
	assess(health.LevelNormal, false)
}

// A purge that fails must not lose what was collected.
func TestPurgeFailureKeepsSaving(t *testing.T) {
	f := newFixture(t)
	calls := 0
	f.k.Update = func(ctx context.Context, fn func(*sql.Tx) error) error {
		if calls++; calls > 1 {
			return errors.New("disk")
		}
		return f.s.Update(ctx, fn)
	}
	if err := f.k.Save(t.Context(), func(*sql.Tx, health.Storage) error { return nil }); err != nil || calls != 2 || !f.k.next.After(f.now) {
		t.Errorf("err = %v, %d calls", err, calls)
	}
}

// The API takes a stop that it never hears of for a crash. A service that
// fails at each start stops cleanly every ten seconds: only the latest count.
func TestStopsAreNotSacrificed(t *testing.T) {
	f := newFixture(t)
	old := start.Add(-2 * keepDetails).UnixMilli()
	for i := range keepStops + 10 {
		f.exec("INSERT INTO outbox (uuid, type, at, data) VALUES (?, 'health', ?, ?)", fmt.Sprintf("stop-%d", i), old, `{"service":{"stopped_at":"2026-01-01T08:00:00Z"}}`)
		f.exec("INSERT INTO outbox (uuid, type, at, data) VALUES (?, 'health', ?, ?)", fmt.Sprintf("running-%d", i), old, `{"service":{"stopped_at":null}}`)
	}
	f.k.MaxBytes = auxiliary + 4.4e6
	f.exec("CREATE TABLE filler (v BLOB)")
	f.exec("INSERT INTO filler VALUES (zeroblob(3400000))")
	if err := f.k.Save(t.Context(), func(*sql.Tx, health.Storage) error { return nil }); err != nil {
		t.Fatal(err)
	}
	var stops, others int
	var oldest string
	f.update(func(tx *sql.Tx) error {
		return errors.Join(tx.QueryRow("SELECT count(*), coalesce((SELECT uuid FROM outbox WHERE uuid LIKE 'stop-%' ORDER BY seq LIMIT 1), '') FROM outbox WHERE uuid LIKE 'stop-%'").Scan(&stops, &oldest),
			tx.QueryRow("SELECT count(*) FROM outbox WHERE uuid LIKE 'running-%'").Scan(&others))
	})
	if stops != keepStops || oldest != "stop-10" || others != 0 {
		t.Errorf("%d stops from %s and %d other states left", stops, oldest, others)
	}
}
