package main

import (
	"database/sql"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/creynal/msp-probe/internal/collect"
	"github.com/creynal/msp-probe/internal/config"
	"github.com/creynal/msp-probe/internal/health"
	"github.com/creynal/msp-probe/internal/ingesttest"
	"github.com/creynal/msp-probe/internal/inventory"
	"github.com/creynal/msp-probe/internal/measure"
	"github.com/creynal/msp-probe/internal/outbox"
	"github.com/creynal/msp-probe/internal/retention"
	"github.com/creynal/msp-probe/internal/store"
)

// site is a probe cut from the API, with its writes on a simulated clock.
type site struct {
	t        *testing.T
	cfg      config.Config
	s        *store.Store
	keeper   *retention.Keeper
	free     int64
	run, now time.Time
	largest  int64 // files of the state directory
	unstable bool  // the links change verdict all the time: nothing to group
}

func newSite(t *testing.T, maxBytes int64) *site {
	return siteIn(t, filepath.Join(t.TempDir(), "state"), maxBytes)
}

func siteIn(t *testing.T, dir string, maxBytes int64) *site {
	at := time.Date(2026, 1, 2, 8, 0, 0, 0, time.UTC)
	p := &site{t: t, run: at, now: at, free: 1 << 40, cfg: config.Config{Mode: config.ModeSync,
		Storage:   config.Storage{StateDir: dir, MaxMegabytes: 500},
		Inventory: config.Inventory{Interfaces: []string{"eth0"}, RecentAfter: config.Duration{Duration: 15 * time.Minute}}}}
	s, err := store.Open(t.Context(), p.cfg.Storage.StateDir, func() time.Time { return at })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	p.s = s
	p.keeper = &retention.Keeper{Update: s.Update, MaxBytes: maxBytes, Free: func() (int64, error) { return p.free, nil },
		Now: func() time.Time { return p.now }, Log: slog.New(slog.DiscardHandler)}
	return p
}

func (p *site) save(links []measure.Record, list ...inventory.Observation) {
	p.t.Helper()
	if err := p.keeper.Save(p.t.Context(), func(tx *sql.Tx, storage health.Storage) error {
		return save(p.t.Context(), tx, p.cfg, collect.Batch{Observations: list, Links: links, Health: health.Snapshot{
			Service:  health.Service{Version: "test", StartedAt: p.run, Heartbeat: p.now},
			Listened: []health.Listened{{Segment: "eth0", Interval: inventory.Interval{Start: p.run, End: p.now}}},
		}}, storage)
	}); err != nil {
		p.t.Fatal(err)
	}
	var size int64
	entries, err := os.ReadDir(p.cfg.Storage.StateDir)
	if err != nil {
		p.t.Fatal(err)
	}
	for _, e := range entries {
		if info, err := e.Info(); err == nil {
			size += info.Size()
		}
	}
	p.largest = max(p.largest, size)
}

// perSave groups the windows, to simulate a week in reasonable time.
const perSave = 6

// period is half an hour of ten links and a few devices, one of them
// new every twelve hours.
func (p *site) period(i int) {
	p.t.Helper()
	p.now = p.now.Add(perSave * measure.Window)
	var links []measure.Record
	for n := range 10 * perSave {
		l, end := n%10, p.now.Add(time.Duration(n/10+1-perSave)*measure.Window)
		rtt := time.Duration(i%50+l+1) * time.Millisecond
		lost := 0
		if p.unstable {
			lost = n / 10 % 2
		}
		links = append(links, measure.Record{Link: fmt.Sprintf("link-%d", l), Path: "lan", Protocol: measure.ICMP, Target: "192.168.1.1", Aggregate: measure.Aggregate{
			Start: end.Add(-measure.Window), End: end, Complete: true, Planned: 10, Received: 10 - lost, Expired: lost,
			RTT: &measure.RTT{Min: rtt, Median: rtt, P95: rtt, Max: rtt}}})
	}
	list := []inventory.Observation{arpFrom(p.now, "00:11:22:00:00:01", "192.168.1.1")}
	list = append(list, arpFrom(p.now, fmt.Sprintf("00:11:22:01:%02x:%02x", i/24>>8, i/24&255), fmt.Sprintf("192.168.%d.%d", i/24>>8&255, 2+i/24%250)))
	// A name that keeps changing makes many states.
	list[0].Attributes = []inventory.Attribute{{Name: inventory.AttrName, Value: fmt.Sprintf("box-%d", i%7), Confidence: inventory.Medium, Rule: "test"}}
	p.save(links, list...)
}

func (p *site) pending(kind string) (n int) {
	p.t.Helper()
	if err := p.s.Update(p.t.Context(), func(tx *sql.Tx) error {
		return tx.QueryRow("SELECT count(*) FROM outbox WHERE type = ? AND rejected IS NULL", kind).Scan(&n)
	}); err != nil {
		p.t.Fatal(err)
	}
	return n
}

func (p *site) losses() map[string]int64 {
	p.t.Helper()
	got := make(map[string]int64)
	if err := p.s.Update(p.t.Context(), func(tx *sql.Tx) error {
		list, err := health.ReadLosses(p.t.Context(), tx)
		for _, l := range list {
			got[l.Kind] = l.Count
		}
		return err
	}); err != nil {
		p.t.Fatal(err)
	}
	return got
}

func (p *site) send(r *ingesttest.Receiver) (batches int) {
	p.t.Helper()
	for ; ; batches++ {
		var b outbox.Batch
		if err := p.s.Update(p.t.Context(), func(tx *sql.Tx) (err error) {
			b, err = outbox.Next(p.t.Context(), tx, p.s.Probe().UUID, p.now, outbox.MaxEvents)
			return err
		}); err != nil {
			p.t.Fatal(err)
		}
		if len(b.Events) == 0 {
			return batches
		}
		response, err := r.Receive(b)
		if err != nil || len(response.Rejected) > 0 {
			p.t.Fatalf("%+v, %v", response.Rejected, err)
		}
		if err := p.s.Update(p.t.Context(), func(tx *sql.Tx) error { return outbox.Settle(p.t.Context(), tx, b, response) }); err != nil {
			p.t.Fatal(err)
		}
	}
}

// same compares what the API knows with the local inventory.
func (p *site) same(r *ingesttest.Receiver) {
	p.t.Helper()
	var devices []inventory.Device
	if err := p.s.Update(p.t.Context(), func(tx *sql.Tx) (err error) {
		devices, err = devicesAt(p.t.Context(), tx, p.cfg, p.now)
		return err
	}); err != nil {
		p.t.Fatal(err)
	}
	if len(devices) != len(r.Devices) {
		p.t.Errorf("the API knows %d devices of %d", len(r.Devices), len(devices))
	}
	for _, d := range devices {
		if got, ok := r.Devices[d.UUID]; !ok || got.State != d.State || got.Attributes["name"].Value != d.Attributes["name"].Value || len(got.Interfaces) != len(d.Interfaces) {
			p.t.Errorf("device %s: the API has %+v", d.UUID, got)
		}
	}
}

const week = int(7 * 24 * time.Hour / (perSave * measure.Window))

// The API may be away for a week without any loss.
func TestWeekWithoutAPI(t *testing.T) {
	t.Parallel()
	p := newSite(t, 500e6)
	for i := range week {
		p.period(i)
	}
	if l := p.losses(); len(l) != 0 {
		t.Errorf("losses = %v", l)
	}
	r := ingesttest.New(p.s.Probe().UUID)
	batches := p.send(r)
	windows := 0
	for _, w := range r.Links {
		windows += max(1, w.Merged)
	}
	// The first window of each link alone, then one event per hour.
	if windows != 10*perSave*week || len(r.Links) != 10*(1+7*24) || len(r.New) != 1+week/24 {
		t.Errorf("%d windows of %d in %d events, %d novelties of %d", windows, 10*perSave*week, len(r.Links), len(r.New), 1+week/24)
	}
	p.same(r)
	t.Logf("%d batches, %.1f MB on disk", batches, float64(p.largest)/1e6)
}

// With too little space, the details go first, never the identities.
func TestQuota(t *testing.T) {
	t.Parallel()
	const quota = 20e6 // 4 of them for the database
	p := newSite(t, quota)
	p.unstable = true
	for i := range week {
		p.period(i)
	}
	if p.largest > quota {
		t.Errorf("%d bytes on disk for a quota of %d", p.largest, int64(quota))
	}
	l := p.losses()
	if l[health.LossPrecision] == 0 || l[health.LossLocalMeasure] == 0 || l[health.LossHealth] == 0 {
		t.Errorf("losses = %v", l)
	}
	r := ingesttest.New(p.s.Probe().UUID)
	// Some windows are combined after they were received but not acknowledged.
	p.send(r)
	if len(r.New) != 1+week/24 {
		t.Errorf("%d novelties of %d", len(r.New), 1+week/24)
	}
	windows := 0
	for _, w := range r.Links {
		windows += max(1, w.Merged)
	}
	if windows+int(l[health.LossLinkWindow]) != 10*perSave*week {
		t.Errorf("%d windows received and %d lost, of %d", windows, l[health.LossLinkWindow], 10*perSave*week)
	}
	p.period(week) // the inventory given up is sent again, if any
	p.send(r)
	p.same(r)
	if n := p.losses(); fmt.Sprint(n) != fmt.Sprint(l) {
		t.Errorf("losses went on once the queue was empty: %v then %v", l, n)
	}
	t.Logf("losses %v, %.1f MB on disk", l, float64(p.largest)/1e6)
}

// A flood of devices, which are never given up while they are unknown to the
// API, reduces the collection. Everything comes back afterwards.
func TestCriticalQuota(t *testing.T) {
	t.Parallel()
	const quota = 17e6
	p := newSite(t, quota)
	p.period(0)
	flood := func(i int) (list []inventory.Observation) {
		for j := range 100 {
			list = append(list, arpFrom(p.now, fmt.Sprintf("00:11:22:02:%02x:%02x", i, j), fmt.Sprintf("192.168.1.%d", j+100)))
		}
		return list
	}
	for i := range 30 {
		p.now = p.now.Add(time.Minute)
		p.save([]measure.Record{{Link: "x"}}, flood(i)...)
	}
	l, found := p.losses(), p.pending(outbox.TypeDeviceNew)
	if l[health.LossObservation] == 0 || l[health.LossDeviceState] == 0 || l[health.LossLinkWindow] == 0 || p.largest > quota {
		t.Errorf("losses = %v, %d bytes", l, p.largest)
	}
	if found+int(l[health.LossObservation]) != 2+30*100 {
		t.Errorf("%d novelties queued and %d observations refused, of %d", found, l[health.LossObservation], 2+30*100)
	}
	// Still alive, and known devices stay present.
	p.now = p.now.Add(time.Hour)
	p.save(nil, arpFrom(p.now, "00:11:22:00:00:01", "192.168.1.1"))
	if s, err := readStatus(t.Context(), p.cfg); err != nil || !s.LastObservation.Equal(p.now) {
		t.Errorf("last observation: %+v, %v", s, err)
	}
	r := ingesttest.New(p.s.Probe().UUID)
	p.send(r)
	p.keeper.MaxBytes = 500e6
	for range 2 { // the device refused last comes back
		p.now = p.now.Add(5 * time.Minute)
		p.save(nil, flood(29)...)
		p.send(r)
	}
	p.same(r)
	if len(r.New) < found+100 {
		t.Errorf("%d novelties", len(r.New))
	}
	t.Logf("losses %v, %.1f MB on disk", l, float64(p.largest)/1e6)
}

// A disk filled by others stops the growth but erases nothing.
func TestDiskFull(t *testing.T) {
	t.Parallel()
	p := newSite(t, 500e6)
	for i := range 4 {
		p.period(i)
	}
	windows, states := p.pending(outbox.TypeLinkWindow), p.pending(outbox.TypeDeviceChanged)
	p.free = 1 << 20
	p.now = p.now.Add(48 * time.Hour) // old enough to be given up
	p.save(nil)
	stranger := arpFrom(p.now, "00:11:22:09:00:01", "192.168.1.250")
	known := arpFrom(p.now, "00:11:22:00:00:01", "192.168.1.1")
	p.save([]measure.Record{{Link: "x"}}, stranger, known)
	if w, s := p.pending(outbox.TypeLinkWindow), p.pending(outbox.TypeDeviceChanged); w != windows || s != states {
		t.Errorf("%d windows of %d and %d states of %d left", w, windows, s, states)
	}
	if l := p.losses(); l[health.LossObservation] != 1 || l[health.LossLinkWindow] != 1 || len(l) != 2 {
		t.Errorf("losses = %v", l)
	}
	clockWas := p.now
	p.free = 1 << 40
	p.now = p.now.Add(5 * time.Minute)
	p.save(nil, stranger)
	r := ingesttest.New(p.s.Probe().UUID)
	p.send(r)
	p.same(r)
	if len(r.Devices) != 3 || !clockWas.Before(p.now) {
		t.Errorf("%d devices", len(r.Devices))
	}
}

func messages(list []finding) string {
	var texts []string
	for _, f := range list {
		texts = append(texts, f.Message)
	}
	return strings.Join(texts, "|")
}

func TestStatusStorage(t *testing.T) {
	now := time.Date(2026, 1, 2, 8, 0, 0, 0, time.UTC)
	setClock(t, now)
	s := status{GeneratedAt: now, Storage: health.Storage{Level: health.LevelCritical, UsedBytes: 4e8, LimitBytes: 4.4e8, Losses: []health.Loss{
		{Kind: health.LossLinkWindow, Count: 12, Last: now.Add(-time.Hour)}, {Kind: health.LossHealth, Count: 3, Last: now.Add(-48 * time.Hour)},
		{Kind: health.LossPrecision, Count: 50, Last: now}}}}
	s.judgeStorage()
	want := "local storage full, collection reduced|out of space, link measurements lost: 12 in total, last 1 h 00 min ago"
	if got := messages(s.Problems); got != want {
		t.Errorf("problems = %q", got)
	}
	if s.Problems[0].Code != problemStorageCritical || s.Problems[1].Code != problemDataLost || s.Problems[1].Subject != health.LossLinkWindow {
		t.Errorf("codes = %+v", s.Problems)
	}
	for _, f := range []string{"Storage: 400.0 MB of 440", "measurements grouped by hour: 50", "health states not sent: 3"} {
		if !strings.Contains(s.text(), f) {
			t.Errorf("missing %q in\n%s", f, s.text())
		}
	}
}

// TestKilledWriter kills a process that writes and purges without pause.
func TestKilledWriter(t *testing.T) {
	const variable = "PROBE_TEST_KILLED_WRITER"
	if dir := os.Getenv(variable); dir != "" {
		writeForever(t, dir)
		return
	}
	p := newSite(t, 500e6)
	dir, id := p.cfg.Storage.StateDir, p.s.Probe().UUID
	reopen := func() {
		t.Helper()
		s, err := store.Open(t.Context(), dir, clock)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.Close() })
		p.s, p.keeper.Update = s, s.Update
	}
	last := int64(0)
	for range 12 {
		if err := p.s.Close(); err != nil {
			t.Fatal(err)
		}
		child := exec.Command(os.Args[0], "-test.run=^TestKilledWriter$")
		child.Env = append(os.Environ(), variable+"="+dir)
		child.Stderr = os.Stderr
		ready, err := child.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := child.Start(); err != nil {
			t.Fatal(err)
		}
		// One byte per write: enough of them, however slow the machine.
		buf := make([]byte, 5+rand.N(10))
		if _, err := io.ReadFull(ready, buf); err != nil {
			t.Fatal(err)
		}
		written := p.now.Add(time.Duration(len(buf)) * perSave * measure.Window)
		time.Sleep(rand.N(50 * time.Millisecond))
		if err := child.Process.Kill(); err != nil {
			t.Fatal("the writer stopped by itself")
		}
		child.Wait() // killed, as asked

		reopen()
		if p.s.Probe().UUID != id {
			t.Fatal("the identity changed")
		}
		var integrity string
		var broken, orphans, unannounced int
		var seq, at int64
		if err := p.s.Update(t.Context(), func(tx *sql.Tx) error {
			for query, into := range map[string]any{
				"PRAGMA integrity_check":                                                      &integrity,
				"SELECT count(*) FROM pragma_foreign_key_check":                               &broken,
				"SELECT coalesce(max(seq), 0) FROM sqlite_sequence WHERE name = 'outbox'":     &seq,
				"SELECT coalesce(max(heartbeat_at), 0) FROM service_state":                    &at,
				"SELECT count(*) FROM devices WHERE id NOT IN (SELECT device_id FROM events)": &orphans,
				"SELECT count(*) FROM events WHERE uuid NOT IN (SELECT uuid FROM outbox)":     &unannounced,
			} {
				if err := tx.QueryRow(query).Scan(into); err != nil {
					return fmt.Errorf("%s: %w", query, err)
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if integrity != "ok" || time.UnixMilli(at).Before(written) || broken+orphans+unannounced != 0 || seq < last {
			t.Fatalf("integrity %s, last write %v, expected %v, %d broken references, %d devices without event, %d events not queued, number %d after %d",
				integrity, time.UnixMilli(at).UTC(), written, broken, orphans, unannounced, seq, last)
		}
		last, p.now = seq, time.UnixMilli(at).UTC()
	}
	r := ingesttest.New(id)
	for range 2 {
		p.now = p.now.Add(5 * time.Minute)
		p.save(nil)
		p.send(r)
	}
	p.same(r)
	if len(r.New) == 0 || len(p.losses()) == 0 {
		t.Error("the writer did not write or did not purge")
	}
	t.Logf("%d events numbered, %d devices, losses %v", last, len(r.New), p.losses())
}

func writeForever(t *testing.T, dir string) {
	p := siteIn(t, dir, 17e6) // small enough to purge all the time
	var at int64
	if err := p.s.Update(t.Context(), func(tx *sql.Tx) error {
		return tx.QueryRow("SELECT coalesce(max(heartbeat_at), 0) FROM service_state").Scan(&at)
	}); err != nil {
		t.Fatal(err)
	}
	if at > 0 {
		p.now = time.UnixMilli(at).UTC()
	}
	for i := int(p.now.Sub(p.run) / (perSave * measure.Window)); ; i++ {
		p.period(i)
		fmt.Print(".")
	}
}
