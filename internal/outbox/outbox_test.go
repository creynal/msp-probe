package outbox_test

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"math/rand/v2"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/creynal/msp-probe/internal/health"
	"github.com/creynal/msp-probe/internal/ingesttest"
	"github.com/creynal/msp-probe/internal/inventory"
	"github.com/creynal/msp-probe/internal/measure"
	"github.com/creynal/msp-probe/internal/outbox"
	"github.com/creynal/msp-probe/internal/store"
)

const recentAfter = 15 * time.Minute

type probe struct {
	t   testing.TB
	dir string
	s   *store.Store
	now time.Time
	run time.Time // start of the service
}

func newProbe(t testing.TB) *probe {
	t.Helper()
	at := time.Date(2026, 1, 2, 8, 0, 0, 0, time.UTC)
	p := &probe{t: t, dir: filepath.Join(t.TempDir(), "s"), now: at, run: at}
	p.open()
	t.Cleanup(func() { p.s.Close() })
	return p
}

func (p *probe) open() {
	p.t.Helper()
	s, err := store.Open(p.t.Context(), p.dir, func() time.Time { return p.now })
	if err != nil {
		p.t.Fatal(err)
	}
	p.s = s
}

func (p *probe) update(fn func(tx *sql.Tx) error) {
	p.t.Helper()
	if err := p.s.Update(p.t.Context(), fn); err != nil {
		p.t.Fatal(err)
	}
}

// write does what the service does with a batch.
func (p *probe) write(tx *sql.Tx, links []measure.Record, stopped bool, list ...inventory.Observation) error {
	c := outbox.Change{RecentAfter: recentAfter, Health: health.Snapshot{
		Service: health.Service{Version: "test", StartedAt: p.run, Heartbeat: p.now},
		// The message is for the technician: it may name files of the site.
		Collectors: []health.Collector{{Name: health.Directory, State: health.Denied, Cause: health.CauseFile, Message: "/etc/probe/site-secret: missing", Since: p.run}},
		Listened:   []health.Listened{{Segment: "eth0", Interval: inventory.Interval{Start: p.run, End: p.now}}},
	}}
	if stopped {
		c.Health.Service.StoppedAt = &p.now
	}
	for _, o := range list {
		r, err := inventory.Apply(p.t.Context(), tx, o)
		if err != nil {
			return err
		}
		c.Touched = append(c.Touched, r.Device)
	}
	if err := errors.Join(measure.Save(p.t.Context(), tx, links), health.Record(p.t.Context(), tx, c.Health)); err != nil {
		return err
	}
	return outbox.Record(p.t.Context(), tx, c)
}

func (p *probe) save(list ...inventory.Observation) {
	p.t.Helper()
	p.update(func(tx *sql.Tx) error { return p.write(tx, nil, false, list...) })
}

func (p *probe) pass(d time.Duration) { p.now = p.now.Add(d) }

func (p *probe) next() (b outbox.Batch) {
	p.t.Helper()
	p.update(func(tx *sql.Tx) (err error) {
		b, err = outbox.Next(p.t.Context(), tx, p.s.Probe().UUID, p.now, outbox.MaxEvents)
		return err
	})
	return b
}

func (p *probe) settle(b outbox.Batch, r outbox.Response) error {
	return p.s.Update(p.t.Context(), func(tx *sql.Tx) error { return outbox.Settle(p.t.Context(), tx, b, r) })
}

func (p *probe) counts() (c outbox.Counts) {
	p.t.Helper()
	p.update(func(tx *sql.Tx) (err error) { c, err = outbox.Count(p.t.Context(), tx); return err })
	return c
}

// send empties the queue into a receiver.
func (p *probe) send(r *ingesttest.Receiver) {
	p.t.Helper()
	for {
		b := p.next()
		if len(b.Events) == 0 {
			return
		}
		response, err := r.Receive(b)
		if err != nil {
			p.t.Fatal(err)
		}
		if err := p.settle(b, response); err != nil {
			p.t.Fatal(err)
		}
	}
}

func (p *probe) types() string {
	p.t.Helper()
	var list []string
	for _, e := range p.next().Events {
		list = append(list, e.Type)
	}
	return strings.Join(list, " ")
}

func (p *probe) wantTypes(want string) {
	p.t.Helper()
	if got := p.types(); got != want {
		p.t.Errorf("queue = %q, want %q", got, want)
	}
}

func (p *probe) seen(mac byte, ip string) inventory.Observation {
	o := inventory.Observation{Source: "arp", Kind: inventory.Presence, ObservedAt: p.now, Segment: "eth0", MAC: fmt.Sprintf("00:11:22:00:00:%02x", mac)}
	if ip != "" {
		o.IPs = []netip.Addr{netip.MustParseAddr(ip)}
	}
	return o
}

func named(o inventory.Observation, name string) inventory.Observation {
	o.Attributes = append(o.Attributes, inventory.Attribute{Name: inventory.AttrName, Value: name, Confidence: inventory.Medium, Rule: "test"})
	return o
}

func acceptAll(b outbox.Batch) outbox.Response {
	r := outbox.Response{SchemaVersion: outbox.SchemaVersion}
	for _, e := range b.Events {
		r.Accepted = append(r.Accepted, e.ID)
	}
	return r
}

func TestOnlyChangesAreQueued(t *testing.T) {
	t.Parallel()
	p := newProbe(t)
	r := ingesttest.New(p.s.Probe().UUID)
	p.save()
	p.wantTypes("health snapshot_page") // an empty inventory is a result
	p.send(r)

	p.pass(time.Minute)
	p.save(p.seen(1, "192.168.1.10"))
	p.wantTypes("device_changed device_new")
	p.send(r)

	p.pass(time.Minute)
	p.save(p.seen(1, "192.168.1.10")) // confirmation
	p.wantTypes("")

	p.pass(time.Minute)
	p.save(named(p.seen(1, "192.168.1.10"), "pc"))
	p.wantTypes("device_changed")
	p.send(r)

	// The previous user of an address is told too.
	p.pass(time.Minute)
	p.save(p.seen(2, "192.168.1.10"))
	p.wantTypes("device_changed device_changed device_new")
	p.send(r)
	for _, d := range r.Devices {
		if want := map[bool]int{true: 0, false: 1}[d.Attributes["name"].Value == "pc"]; len(d.Addresses) != want {
			t.Errorf("addresses = %+v, want %d", d.Addresses, want)
		}
	}

	// Time alone: both become stale at the next sweep.
	p.pass(20 * time.Minute)
	p.save()
	p.wantTypes("device_changed device_changed health")
	p.send(r)
	for _, d := range r.Devices {
		if d.State != inventory.StateStale {
			t.Errorf("state = %s", d.State)
		}
	}
	if len(r.New) != 2 {
		t.Errorf("novelties = %v", r.New)
	}

	p.pass(time.Minute)
	p.update(func(tx *sql.Tx) error {
		return p.write(tx, []measure.Record{{Link: "box", Aggregate: measure.Aggregate{Planned: 10}}}, true)
	})
	p.wantTypes("link_window health") // the stop is worth telling
	p.send(r)
	if len(r.Links) != 1 || r.Health.Service.StoppedAt == nil {
		t.Errorf("links %v, health %+v", r.Links, r.Health)
	}
}

// Both sides of a transaction survive a power cut, or neither does.
func TestCrashAroundCommit(t *testing.T) {
	t.Parallel()
	p := newProbe(t)
	p.save()
	crash := func() *probe { // the files as the dead process left them
		copied := &probe{t: t, dir: filepath.Join(t.TempDir(), "s"), now: p.now, run: p.run}
		if err := os.CopyFS(copied.dir, os.DirFS(p.dir)); err != nil {
			t.Fatal(err)
		}
		if err := errors.Join(os.Chmod(copied.dir, 0o700), os.Remove(filepath.Join(copied.dir, "probe.lock"))); err != nil && !errors.Is(err, fs.ErrNotExist) {
			t.Fatal(err)
		}
		copied.open()
		t.Cleanup(func() { copied.s.Close() })
		return copied
	}
	devices := func(p *probe) (n int) {
		p.update(func(tx *sql.Tx) error { return tx.QueryRow("SELECT count(*) FROM devices").Scan(&n) })
		return n
	}
	var before *probe
	p.pass(time.Second)
	p.update(func(tx *sql.Tx) error {
		err := p.write(tx, nil, false, p.seen(1, ""))
		before = crash()
		return err
	})
	after := crash()
	before.wantTypes("health snapshot_page")
	after.wantTypes("health snapshot_page device_changed device_new")
	if devices(before) != 0 || devices(after) != 1 {
		t.Errorf("devices: %d before, %d after", devices(before), devices(after))
	}
	if !reflect.DeepEqual(after.next().Events, p.next().Events) {
		t.Error("identifiers or numbers changed after the restart")
	}
	// The lost change is found again, as new.
	before.save(before.seen(1, ""))
	before.wantTypes("health snapshot_page device_changed device_new")

	// A failure of the queue cancels the business change.
	failure := errors.New("refused")
	if err := p.s.Update(t.Context(), func(tx *sql.Tx) error { return errors.Join(p.write(tx, nil, false, p.seen(2, "")), failure) }); !errors.Is(err, failure) {
		t.Fatal(err)
	}
	if devices(p) != 1 || p.counts().Pending != 4 {
		t.Error("partial effect of a cancelled transaction")
	}
}

func TestSettle(t *testing.T) {
	t.Parallel()
	p := newProbe(t)
	p.save(p.seen(1, ""), p.seen(2, ""), p.seen(3, ""))
	b := p.next()
	if len(b.Events) != 5 { // three novelties, health, snapshot
		t.Fatalf("%d events", len(b.Events))
	}
	id := func(i int) uuid.UUID { return b.Events[i].ID }
	for name, r := range map[string]outbox.Response{
		"version":         {SchemaVersion: 2, Accepted: []uuid.UUID{id(0)}},
		"unknown event":   {SchemaVersion: 1, Accepted: []uuid.UUID{id(0), uuid.New()}},
		"cited twice":     {SchemaVersion: 1, Accepted: []uuid.UUID{id(0), id(0)}},
		"both outcomes":   {SchemaVersion: 1, Accepted: []uuid.UUID{id(0)}, Rejected: []outbox.Rejection{{ID: id(0), Code: "invalid"}}},
		"unknown code":    {SchemaVersion: 1, Accepted: []uuid.UUID{id(0)}, Rejected: []outbox.Rejection{{ID: id(1), Code: "reboot"}}},
		"unknown refusal": {SchemaVersion: 1, Rejected: []outbox.Rejection{{ID: uuid.New(), Code: "invalid"}}},
	} {
		if err := p.settle(b, r); !errors.Is(err, outbox.ErrResponse) {
			t.Errorf("%s: err = %v", name, err)
		}
		if c := p.counts(); c != (outbox.Counts{Pending: 5}) {
			t.Fatalf("%s: queue changed: %+v", name, c)
		}
	}
	if err := p.settle(b, outbox.Response{SchemaVersion: 1, Accepted: []uuid.UUID{id(1), id(4)}, Rejected: []outbox.Rejection{{ID: id(0), Code: "invalid"}}}); err != nil {
		t.Fatal(err)
	}
	if c := p.counts(); c != (outbox.Counts{Pending: 2, Rejected: 1}) {
		t.Errorf("counts = %+v", c)
	}
	// The rest keeps its identifiers, after a restart too.
	if err := p.s.Close(); err != nil {
		t.Fatal(err)
	}
	p.open()
	if got := p.next().Events; !reflect.DeepEqual(got, []outbox.Event{b.Events[2], b.Events[3]}) {
		t.Errorf("remaining = %+v", got)
	}
	// Numbers are not reused once the queue is empty.
	b = p.next()
	last := b.Events[1].Seq
	if err := p.settle(b, acceptAll(b)); err != nil {
		t.Fatal(err)
	}
	p.pass(time.Second)
	p.save(p.seen(4, ""))
	if e := p.next().Events[0]; e.Seq <= last {
		t.Errorf("number %d after %d", e.Seq, last)
	}
}

func TestBatchesAreBounded(t *testing.T) {
	t.Parallel()
	p := newProbe(t)
	p.save()
	p.update(func(tx *sql.Tx) error {
		// The last one is alone in its batch rather than stuck.
		sizes := append(slices.Repeat([]int{10}, 600), slices.Repeat([]int{100 << 10}, 40)...)
		for _, size := range append(sizes, 2<<20) {
			if _, err := tx.Exec("INSERT INTO outbox (uuid, type, at, data) VALUES (?, 'x', 0, ?)", uuid.New().String(), `"`+strings.Repeat("a", size)+`"`); err != nil {
				return err
			}
		}
		return nil
	})
	last := int64(0)
	for {
		b := p.next()
		if len(b.Events) == 0 {
			break
		}
		size := 0
		for _, e := range b.Events {
			size += len(e.Data)
			if e.Seq <= last {
				t.Fatal("wrong order")
			}
			last = e.Seq
		}
		if len(b.Events) > 500 || size > 1<<20 && len(b.Events) > 1 {
			t.Errorf("%d events, %d bytes", len(b.Events), size)
		}
		if err := p.settle(b, acceptAll(b)); err != nil {
			t.Fatal(err)
		}
	}
}

// pages returns a probe whose queue only holds a snapshot of n devices.
func pages(t testing.TB, n int) (*probe, outbox.Batch) {
	p := newProbe(t)
	var list []inventory.Observation
	for i := range n {
		o := p.seen(0, fmt.Sprintf("10.0.%d.%d", i/250, i%250+1))
		o.MAC = fmt.Sprintf("00:11:22:01:%02x:%02x", i/256, i%256)
		list = append(list, named(o, fmt.Sprintf("workstation-%04d", i)))
	}
	p.save(list...)
	b := p.next()
	b.Events = slices.DeleteFunc(b.Events, func(e outbox.Event) bool { return e.Type != outbox.TypeSnapshotPage })
	return p, b
}

func TestFragmentedSnapshot(t *testing.T) {
	t.Parallel()
	p, b := pages(t, 250)
	if len(b.Events) < 3 {
		t.Fatalf("%d pages", len(b.Events))
	}
	r := ingesttest.New(p.s.Probe().UUID)
	ghost := uuid.New() // known by the API, e.g. from a lost database
	r.Devices[ghost] = outbox.DeviceState{UUID: ghost}
	receive := func(events ...outbox.Event) {
		t.Helper()
		part := b
		part.Events = events
		if _, err := r.Receive(part); err != nil {
			t.Fatal(err)
		}
	}
	receive(b.Events[2])
	receive(b.Events[0])
	receive(b.Events[0], b.Events[2]) // retransmission
	if _, ok := r.Devices[ghost]; !ok || len(r.Devices) > 250 {
		t.Fatal("incomplete snapshot: a device was removed, or the missing page was guessed")
	}
	// Found after the snapshot, whose missing page comes later.
	young := uuid.New()
	text, err := json.Marshal(outbox.DeviceState{UUID: young})
	if err != nil {
		t.Fatal(err)
	}
	receive(outbox.Event{ID: uuid.New(), Seq: b.Events[len(b.Events)-1].Seq + 1, Type: outbox.TypeDeviceChanged, Data: text})
	receive(b.Events[1:]...)
	if _, ok := r.Devices[young]; !ok {
		t.Error("a device found since was removed")
	}
	delete(r.Devices, young)
	if _, ok := r.Devices[ghost]; ok || len(r.Devices) != 250 {
		t.Errorf("%d devices after the whole snapshot, ghost present: %v", len(r.Devices), ok)
	}
}

func TestSnapshotSchedule(t *testing.T) {
	t.Parallel()
	p := newProbe(t)
	r := ingesttest.New(p.s.Probe().UUID)
	at := []time.Duration{}
	step := func() {
		p.save(p.seen(1, ""))
		for _, e := range p.next().Events {
			if e.Type == outbox.TypeSnapshotPage {
				at = append(at, p.now.Sub(p.run))
			}
		}
	}
	for p.now.Sub(p.run) < 72*time.Hour {
		step()
		p.send(r)
		p.pass(30 * time.Minute)
	}
	if len(at) != 4 && len(at) != 3 || at[0] != 0 || at[1] < 12*time.Hour || at[1] > 24*time.Hour+30*time.Minute || at[2]-at[1] < 24*time.Hour || at[2]-at[1] > 24*time.Hour+30*time.Minute {
		t.Errorf("snapshots at %v", at)
	}
	// API unreachable for three days: one waiting snapshot is enough.
	for range 3 * 24 {
		p.save(p.seen(1, ""))
		p.pass(time.Hour)
	}
	count := 0
	for _, e := range p.next().Events {
		if e.Type == outbox.TypeSnapshotPage {
			count++
		}
	}
	if count != 1 {
		t.Errorf("%d snapshots waiting", count)
	}
	p.send(r)
	p.save()
	p.send(r)
	// A clock set back does not suspend anything.
	p.pass(-90 * 24 * time.Hour)
	p.save()
	p.wantTypes("health snapshot_page")
}

func TestMergedDevices(t *testing.T) {
	t.Parallel()
	p := newProbe(t)
	r := ingesttest.New(p.s.Probe().UUID)
	p.save(p.seen(1, ""))
	p.send(r)
	p.pass(time.Second)
	entry := inventory.Observation{Source: "ldap", Kind: inventory.Documentary, ObservedAt: p.now, ExternalIDs: []inventory.ExternalID{{Kind: "ad", Value: "X"}}}
	p.save(entry, p.seen(2, ""))
	p.send(r)
	if len(r.Devices) != 3 {
		t.Fatalf("%d devices", len(r.Devices))
	}
	p.pass(time.Second)
	link := p.seen(2, "")
	link.ExternalIDs = entry.ExternalIDs
	p.save(link)
	p.wantTypes("device_merged device_changed")
	if e := p.next().Events[0]; !strings.Contains(string(e.Data), `"rule":"strong_identifier"`) {
		t.Errorf("merge = %s", e.Data)
	}
	p.send(r)
	p.check(r)

	// Found and merged within one transaction: announced once, as the kept one.
	p.pass(time.Second)
	other := inventory.Observation{Source: "ldap", Kind: inventory.Documentary, ObservedAt: p.now, ExternalIDs: []inventory.ExternalID{{Kind: "ad", Value: "Y"}}}
	link = p.seen(3, "")
	link.ExternalIDs = other.ExternalIDs
	p.save(other, p.seen(3, ""), link)
	p.wantTypes("device_changed device_new")
	p.send(r)
	p.check(r)
	announced := 0
	for id := range r.New {
		if _, ok := r.Devices[id]; ok {
			announced++
		}
	}
	if announced != 2 || len(r.New) != 3 { // the merged one was announced before
		t.Errorf("%d devices announced, %d notices", announced, len(r.New))
	}
}

// check compares the receiver with the local inventory, except for dates,
// which are only sent along with a change.
func (p *probe) check(r *ingesttest.Receiver) {
	p.t.Helper()
	var local []inventory.Device
	p.update(func(tx *sql.Tx) error {
		listened, err := health.ReadListened(p.t.Context(), tx)
		if err != nil {
			return err
		}
		local, err = inventory.Read(p.t.Context(), tx, inventory.Freshness{Now: p.now, RecentAfter: recentAfter, Listened: listened})
		return err
	})
	if len(local) != len(r.Devices) {
		p.t.Errorf("%d devices received, %d expected", len(r.Devices), len(local))
	}
	for _, d := range local {
		got, ok := r.Devices[d.UUID]
		if !ok || got.State != d.State || got.Type != d.Type || got.Attributes["name"].Value != d.Attributes["name"].Value ||
			len(got.Interfaces) != len(d.Interfaces) || len(got.ExternalIDs) != len(d.ExternalIDs) {
			p.t.Errorf("received %+v\nwant %+v", got, d)
		}
		current := 0
		for _, a := range d.Addresses {
			if !a.Reassigned {
				current++
			}
		}
		if len(got.Addresses) != current {
			p.t.Errorf("addresses %+v, want %d of %+v", got.Addresses, current, d.Addresses)
		}
	}
}

// Whatever the losses, duplicates and disorder, the receiver ends up with
// the local inventory.
func TestConvergence(t *testing.T) {
	for seed := range uint64(4) {
		t.Run(fmt.Sprint(seed), func(t *testing.T) {
			t.Parallel()
			rng := rand.New(rand.NewPCG(seed, 1))
			p := newProbe(t)
			r := ingesttest.New(p.s.Probe().UUID)
			var late []outbox.Batch // requests duplicated by the network
			for range 80 {
				p.pass(time.Duration(rng.IntN(600)) * time.Second)
				var list []inventory.Observation
				for range rng.IntN(4) {
					o := p.seen(byte(rng.IntN(12)), fmt.Sprintf("192.168.1.%d", 10+rng.IntN(15)))
					if rng.IntN(3) == 0 {
						o = named(o, fmt.Sprintf("pc-%d", rng.IntN(20)))
					}
					if rng.IntN(6) == 0 {
						// Fixed pairs: a card never carries two identities.
						o.ExternalIDs = []inventory.ExternalID{{Kind: "ad", Value: o.MAC[len(o.MAC)-1:]}}
					}
					list = append(list, o)
				}
				p.save(list...)
				b := p.next()
				rng.Shuffle(len(b.Events), func(i, j int) { b.Events[i], b.Events[j] = b.Events[j], b.Events[i] })
				b.Events = b.Events[:rng.IntN(len(b.Events)+1)] // partial processing
				switch rng.IntN(4) {
				case 0: // the request is lost, or arrives much later
					late = append(late, b)
				case 1: // the response is lost
					if _, err := r.Receive(b); err != nil {
						t.Fatal(err)
					}
				default:
					response, err := r.Receive(b)
					if err != nil {
						t.Fatal(err)
					}
					if err := p.settle(b, response); err != nil {
						t.Fatal(err)
					}
				}
				if len(late) > 0 && rng.IntN(3) == 0 {
					if _, err := r.Receive(late[0]); err != nil {
						t.Fatal(err)
					}
					late = late[1:]
				}
			}
			p.pass(10 * time.Minute)
			p.save()
			p.send(r)
			for _, b := range late {
				if _, err := r.Receive(b); err != nil {
					t.Fatal(err)
				}
			}
			p.check(r)
			for id, n := range r.New {
				if n != 1 {
					t.Errorf("%s announced %d times", id, n)
				}
			}
		})
	}
}

// An event that the API refuses does not block the others.
func TestRejectedEventIsIsolated(t *testing.T) {
	t.Parallel()
	p := newProbe(t)
	r := ingesttest.New(p.s.Probe().UUID)
	r.Refuse = func(e outbox.Event) string {
		if e.Type == outbox.TypeHealth {
			if text := string(e.Data); !strings.Contains(text, `"cause":"file"`) || strings.Contains(text, "message") || strings.Contains(text, "site-secret") {
				t.Errorf("health event: %s", text)
			}
			return outbox.RejectInvalid
		}
		return ""
	}
	p.save(p.seen(1, ""))
	p.send(r)
	if c := p.counts(); c != (outbox.Counts{Rejected: 1}) || len(r.Devices) != 1 {
		t.Errorf("counts = %+v, %d devices", c, len(r.Devices))
	}
}

// A database restored from a backup numbers its events below those already
// received: a new stream makes them count again.
func TestRestoredDatabase(t *testing.T) {
	t.Parallel()
	p := newProbe(t)
	r := ingesttest.New(p.s.Probe().UUID)
	p.save(p.seen(1, ""))
	p.send(r)
	if err := p.s.Close(); err != nil {
		t.Fatal(err)
	}
	backup := &probe{t: t, dir: filepath.Join(t.TempDir(), "s"), now: p.now, run: p.run}
	if err := errors.Join(os.CopyFS(backup.dir, os.DirFS(p.dir)), os.Chmod(backup.dir, 0o700)); err != nil {
		t.Fatal(err)
	}
	p.open()
	for i := range 10 {
		p.pass(time.Second)
		p.save(named(p.seen(1, ""), fmt.Sprint("nom-", i)), p.seen(byte(20+i), ""))
		p.send(r)
	}

	backup.now = p.now.Add(time.Minute)
	backup.open()
	defer backup.s.Close()
	backup.update(func(tx *sql.Tx) error { return outbox.Renew(t.Context(), tx) })
	backup.save(named(backup.seen(1, ""), "restored"))
	backup.send(r)
	backup.check(r)
}

// Turning the transmission on later does not announce the known devices.
func TestLateActivation(t *testing.T) {
	t.Parallel()
	p := newProbe(t)
	p.update(func(tx *sql.Tx) error { _, err := inventory.Apply(t.Context(), tx, p.seen(1, "")); return err })
	p.pass(time.Hour)
	p.run = p.now
	p.save(p.seen(1, ""), p.seen(2, ""))
	p.wantTypes("device_new health snapshot_page")
	if b := p.next(); len(b.Events) > 0 {
		var page outbox.SnapshotPage
		if err := json.Unmarshal(b.Events[len(b.Events)-1].Data, &page); err != nil || len(page.Devices) != 2 {
			t.Errorf("%d devices, %v", len(page.Devices), err)
		}
	}
}

func TestLongListsAreBounded(t *testing.T) {
	t.Parallel()
	p := newProbe(t)
	r := ingesttest.New(p.s.Probe().UUID)
	p.save()
	router := func() inventory.Observation {
		o := p.seen(1, "")
		for i := range 200 {
			o.IPs = append(o.IPs, netip.AddrFrom4([4]byte{192, 168, 1, byte(i)}))
		}
		return o
	}
	p.save(router())
	p.send(r)
	for _, d := range r.Devices {
		if !d.Truncated || len(d.Addresses) != 16 {
			t.Errorf("%d addresses, truncated %v", len(d.Addresses), d.Truncated)
		}
	}
	p.pass(time.Minute)
	o := router()
	o.IPs = o.IPs[50:120]
	p.save(o) // the selection does not depend on the last confirmation
	p.wantTypes("")
}

// The examples of the contract are what the code produces and accepts.
func TestContractExamples(t *testing.T) {
	text, err := os.ReadFile("../../docs/ingestion.md")
	if err != nil {
		t.Fatal(err)
	}
	r := ingesttest.New(uuid.MustParse("5f0c7f0a-3d56-4c53-9d0b-0d1f2a3b4c5d"))
	kinds := make(map[string]bool)
	for i, block := range strings.Split(string(text), "```json\n")[1:] {
		block, _, _ = strings.Cut(block, "```")
		if strings.Contains(block, `"accepted"`) {
			var response outbox.Response
			if err := ingesttest.Strict([]byte(block), &response); err != nil {
				t.Errorf("block %d: %v", i, err)
			}
			continue
		}
		var b outbox.Batch
		if err := ingesttest.Strict([]byte(block), &b); err != nil {
			t.Fatalf("block %d: %v", i, err)
		}
		for _, e := range b.Events {
			kinds[e.Type] = true
		}
		response, err := r.Receive(b)
		if err != nil || len(response.Accepted) != len(b.Events) {
			t.Errorf("block %d refused: %+v, %v", i, response, err)
		}
		// Nothing missing either: encoding the decoded values gives the same document.
		for _, e := range b.Events {
			var v any
			switch e.Type {
			case outbox.TypeDeviceChanged:
				v = new(outbox.DeviceState)
			case outbox.TypeDeviceNew:
				v = new(outbox.DeviceNew)
			case outbox.TypeDeviceMerged:
				v = new(outbox.DeviceMerged)
			case outbox.TypeLinkWindow:
				v = new(measure.Record)
			case outbox.TypeSample:
				v = new(measure.Sample)
			case outbox.TypeThroughput:
				v = new(measure.Download)
			case outbox.TypeHealth:
				v = new(outbox.Health)
			case outbox.TypeSnapshotPage:
				v = new(outbox.SnapshotPage)
			}
			var want, got any
			if err := errors.Join(json.Unmarshal(e.Data, v), json.Unmarshal(e.Data, &want)); err != nil {
				t.Fatal(err)
			}
			encoded, err := json.Marshal(v)
			if err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(encoded, &got); err != nil || !reflect.DeepEqual(got, want) {
				t.Errorf("%s: the example differs from\n%s", e.Type, encoded)
			}
		}
	}
	if len(kinds) != 8 {
		t.Errorf("types shown: %v", kinds)
	}
}
