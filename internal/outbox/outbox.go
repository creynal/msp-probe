package outbox

import (
	"context"
	"database/sql"
	"encoding/json"
	json2 "encoding/json/v2"
	"errors"
	"fmt"
	"math/rand/v2"
	"time"
	"uuid"

	"github.com/creynal/msp-probe/internal/health"
	"github.com/creynal/msp-probe/internal/inventory"
	"github.com/creynal/msp-probe/internal/measure"
)

const (
	// sweepEvery is how often time alone may change a state, e.g. from
	// recent to stale, and how often the health is sent.
	sweepEvery    = 5 * time.Minute
	snapshotEvery = 24 * time.Hour

	maxPageDevices = 100
	maxPageBytes   = 128 << 10
	maxBatchBytes  = 1 << 20

	// MaxEvents is the size limit of a batch.
	MaxEvents = 500
)

// Change is what a transaction just wrote.
type Change struct {
	Touched     []uuid.UUID // devices that received an observation
	Links       []measure.Record
	Samples     []measure.Sample
	Downloads   []measure.Download
	Health      health.Snapshot
	Storage     health.Storage
	RecentAfter time.Duration
	// Reduced queues only identity and health events, for lack of space. The
	// digests stay behind, so the first sweep after it queues the rest.
	Reduced bool
}

type writer struct {
	ctx context.Context
	tx  *sql.Tx
	now time.Time
}

// Record queues the consequences of a change. It must run last in the
// transaction that wrote it: both are kept or neither.
func Record(ctx context.Context, tx *sql.Tx, c Change) error {
	w := writer{ctx, tx, c.Health.Service.Heartbeat}
	// Until the first use, nobody reads the queue: a snapshot replaces the
	// past, and only the devices found by this run are announced as new.
	if err := w.exec(`INSERT INTO sync_state (id, stream, last_event, next_sweep, next_snapshot)
		SELECT 1, ?, coalesce(max(id), 0), 0, 0 FROM events WHERE at < ? ON CONFLICT (id) DO NOTHING`,
		uuid.NewV4().String(), c.Health.Service.StartedAt.UnixMilli()); err != nil {
		return err
	}
	var lastEvent, nextSweep, nextSnapshot int64
	if err := tx.QueryRowContext(ctx, "SELECT last_event, next_sweep, next_snapshot FROM sync_state").
		Scan(&lastEvent, &nextSweep, &nextSnapshot); err != nil {
		return err
	}
	listened, err := health.ReadListened(ctx, tx)
	if err != nil {
		return err
	}
	freshness := inventory.Freshness{Now: w.now, RecentAfter: c.RecentAfter, Listened: listened}

	sweep := w.due(nextSweep, sweepEvery)
	var devices []inventory.Device
	if sweep {
		devices, err = inventory.Read(ctx, tx, freshness)
	} else if len(c.Touched) > 0 {
		devices, err = inventory.ReadAround(ctx, tx, freshness, c.Touched)
	}
	if err != nil {
		return err
	}
	if err := w.merged(); err != nil {
		return err
	}
	// A snapshot already says what changed.
	snapshot := false
	if sweep && !c.Reduced && w.due(nextSnapshot, snapshotEvery) {
		// While a previous one is waiting, it is still right once followed
		// by the changes queued after it.
		if err := tx.QueryRowContext(ctx, "SELECT NOT EXISTS (SELECT 1 FROM outbox WHERE type = ? AND rejected IS NULL)",
			TypeSnapshotPage).Scan(&snapshot); err != nil {
			return err
		}
	}
	if !c.Reduced {
		if err := w.changed(devices, !snapshot); err != nil {
			return err
		}
	}
	if err := w.found(lastEvent); err != nil {
		return err
	}
	links, samples, downloads := c.Links, c.Samples, c.Downloads
	if c.Reduced {
		links, samples, downloads = nil, nil, nil
	}
	for _, l := range links {
		if err := w.add(TypeLinkWindow, l); err != nil {
			return err
		}
	}
	for _, v := range samples {
		if err := w.add(TypeSample, v); err != nil {
			return err
		}
	}
	for _, d := range downloads {
		if err := w.add(TypeThroughput, d); err != nil {
			return err
		}
	}
	if sweep || c.Health.Service.StoppedAt != nil {
		counts, err := Count(ctx, tx)
		if err != nil {
			return err
		}
		collectors := append([]health.Collector{}, c.Health.Collectors...)
		for i := range collectors {
			collectors[i].Message = "" // may name files or addresses of the site
		}
		if err := w.add(TypeHealth, Health{c.Health.Service, collectors, counts, c.Storage}); err != nil {
			return err
		}
	}
	if !sweep {
		return nil
	}
	if err := w.exec("UPDATE sync_state SET next_sweep = ?", w.now.Add(sweepEvery).UnixMilli()); err != nil {
		return err
	}
	if !snapshot {
		return nil
	}
	return w.snapshot(devices, nextSnapshot == 0)
}

// due also holds when the clock went back beyond a whole period.
func (w writer) due(next int64, every time.Duration) bool {
	wait := time.UnixMilli(next).Sub(w.now)
	return wait <= 0 || wait > every
}

func (w writer) exec(query string, args ...any) error {
	_, err := w.tx.ExecContext(w.ctx, query, args...)
	return err
}

func (w writer) add(kind string, data any) error {
	return w.insert(uuid.NewV4().String(), kind, w.now, data)
}

func (w writer) insert(id, kind string, at time.Time, data any) error {
	text, err := json.Marshal(data)
	if err != nil {
		return err
	}
	return w.exec("INSERT INTO outbox (uuid, type, at, data) VALUES (?, ?, ?, ?)", id, kind, at.UnixMilli(), string(text))
}

// collect reads all the rows before the caller writes: there is only one
// connection.
func collect[T any](w writer, query string, scan func(*sql.Rows) (T, error), args ...any) ([]T, error) {
	rows, err := w.tx.QueryContext(w.ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []T
	for rows.Next() {
		item, err := scan(rows)
		if err != nil {
			return nil, err
		}
		list = append(list, item)
	}
	return list, rows.Err()
}

// merged concerns the devices already mentioned to the API.
func (w writer) merged() error {
	type pair struct {
		row  int64
		data DeviceMerged
	}
	list, err := collect(w, `SELECT d.id, d.uuid, k.uuid FROM device_sync s
		JOIN devices d ON d.id = s.device_id JOIN devices k ON k.id = d.merged_into ORDER BY d.id`,
		func(rows *sql.Rows) (p pair, err error) {
			var gone, kept string
			if err := rows.Scan(&p.row, &gone, &kept); err != nil {
				return p, err
			}
			if p.data.Device, err = uuid.Parse(gone); err != nil {
				return p, err
			}
			p.data.Into, err = uuid.Parse(kept)
			return p, err
		})
	if err != nil {
		return err
	}
	for _, p := range list {
		if err := w.add(TypeDeviceMerged, p.data); err != nil {
			return err
		}
		if err := w.exec("DELETE FROM device_sync WHERE device_id = ?", p.row); err != nil {
			return err
		}
	}
	return nil
}

// changed queues the devices that differ from what was last said.
func (w writer) changed(devices []inventory.Device, announce bool) error {
	for _, d := range devices {
		state := describe(d)
		digest, err := state.digest()
		if err != nil {
			return err
		}
		result, err := w.tx.ExecContext(w.ctx, `INSERT INTO device_sync (device_id, digest) SELECT id, ? FROM devices WHERE uuid = ?
			ON CONFLICT (device_id) DO UPDATE SET digest = excluded.digest WHERE digest <> excluded.digest`, digest, d.UUID.String())
		if err != nil {
			return err
		}
		if n, err := result.RowsAffected(); err != nil {
			return err
		} else if n == 0 || !announce {
			continue
		}
		if err := w.add(TypeDeviceChanged, state); err != nil {
			return err
		}
	}
	return nil
}

// found forwards the novelty events, with their own identifier. A device
// merged at once is announced as the one that absorbed it, if not known yet.
func (w writer) found(last int64) error {
	type event struct {
		row, at  int64
		id, kind string
		skip     bool
		data     DeviceNew
	}
	list, err := collect(w, `SELECT e.id, e.uuid, e.type, e.at, coalesce(k.uuid, d.uuid),
			EXISTS (SELECT 1 FROM events o WHERE o.type = e.type AND o.device_id = k.id)
		FROM events e JOIN devices d ON d.id = e.device_id LEFT JOIN devices k ON k.id = d.merged_into
		WHERE e.id > ? ORDER BY e.id`, func(rows *sql.Rows) (e event, err error) {
		var device string
		if err := rows.Scan(&e.row, &e.id, &e.kind, &e.at, &device, &e.skip); err != nil {
			return e, err
		}
		e.data.FirstSeen = time.UnixMilli(e.at).UTC()
		e.data.Device, err = uuid.Parse(device)
		return e, err
	}, last)
	if err != nil {
		return err
	}
	for _, e := range list {
		last = e.row
		if e.skip {
			continue
		}
		if err := w.insert(e.id, e.kind, e.data.FirstSeen, e.data); err != nil {
			return err
		}
	}
	if len(list) == 0 {
		return nil
	}
	return w.exec("UPDATE sync_state SET last_event = ?", last)
}

// snapshot queues the whole inventory.
func (w writer) snapshot(devices []inventory.Device, first bool) error {
	pages := []SnapshotPage{{Devices: []DeviceState{}}} // an empty inventory is one page
	size := 0
	for _, d := range devices {
		state := describe(d)
		text, err := json.Marshal(state)
		if err != nil {
			return err
		}
		page := &pages[len(pages)-1]
		if n := len(page.Devices); n > 0 && (n == maxPageDevices || size+len(text) > maxPageBytes) {
			pages = append(pages, SnapshotPage{})
			page, size = &pages[len(pages)-1], 0
		}
		page.Devices = append(page.Devices, state)
		size += len(text)
	}
	id := uuid.NewV4()
	for i, page := range pages {
		page.Snapshot, page.Page, page.Pages = id, i+1, len(pages)
		if err := w.add(TypeSnapshotPage, page); err != nil {
			return err
		}
	}
	// Probes installed together must not all send theirs at the same time.
	wait := snapshotEvery
	if first {
		wait -= rand.N(snapshotEvery / 2)
	}
	return w.exec("UPDATE sync_state SET next_snapshot = ?", w.now.Add(wait).UnixMilli())
}

// Count returns the size of the queue.
func Count(ctx context.Context, tx *sql.Tx) (c Counts, err error) {
	err = tx.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM outbox) - r, r
		FROM (SELECT count(*) AS r FROM outbox WHERE rejected IS NOT NULL)`).Scan(&c.Pending, &c.Rejected)
	return c, err
}

// Next returns the oldest events, at most limit, or none. Nothing changes
// until Settle.
func Next(ctx context.Context, tx *sql.Tx, probe uuid.UUID, now time.Time, limit int) (Batch, error) {
	b := Batch{SchemaVersion: SchemaVersion, ProbeUUID: probe, SentAt: now.UTC(), Events: []Event{}}
	var stream string
	err := tx.QueryRowContext(ctx, "SELECT stream FROM sync_state").Scan(&stream)
	if errors.Is(err, sql.ErrNoRows) {
		return b, nil
	}
	if err != nil {
		return b, err
	}
	if b.Stream, err = uuid.Parse(stream); err != nil {
		return b, err
	}
	rows, err := tx.QueryContext(ctx, "SELECT seq, uuid, type, at, data FROM outbox WHERE rejected IS NULL ORDER BY seq LIMIT ?", min(limit, MaxEvents))
	if err != nil {
		return b, err
	}
	defer rows.Close()
	size := 0
	for rows.Next() {
		var e Event
		var id string
		var at int64
		var data []byte
		if err := rows.Scan(&e.Seq, &id, &e.Type, &at, &data); err != nil {
			return b, err
		}
		if size += len(data); size > maxBatchBytes && len(b.Events) > 0 {
			break
		}
		if e.ID, err = uuid.Parse(id); err != nil {
			return b, err
		}
		e.At, e.Data = time.UnixMilli(at).UTC(), data
		b.Events = append(b.Events, e)
	}
	return b, rows.Err()
}

// ErrResponse means that a response does not match the request. Nothing is
// deleted from the queue.
var ErrResponse = errors.New("inconsistent response from the API")

// ParseResponse accepts nothing but the expected fields, each at most once.
func ParseResponse(text []byte) (r Response, err error) {
	if err := json2.Unmarshal(text, &r, json2.RejectUnknownMembers(true)); err != nil {
		return r, fmt.Errorf("%w: unexpected JSON", ErrResponse) // the content is not trusted, even in a log
	}
	return r, nil
}

// Settle deletes the accepted events and isolates the rejected ones, which
// no longer block the others.
func Settle(ctx context.Context, tx *sql.Tx, sent Batch, r Response) error {
	if r.SchemaVersion != SchemaVersion {
		return fmt.Errorf("%w: version %d", ErrResponse, r.SchemaVersion)
	}
	open := make(map[uuid.UUID]bool)
	for _, e := range sent.Events {
		open[e.ID] = true
	}
	take := func(id uuid.UUID) error {
		if !open[id] {
			return fmt.Errorf("%w: event never sent or listed twice", ErrResponse)
		}
		open[id] = false
		return nil
	}
	// Everything is checked before the first change.
	for _, id := range r.Accepted {
		if err := take(id); err != nil {
			return err
		}
	}
	for _, j := range r.Rejected {
		if err := take(j.ID); err != nil {
			return err
		}
		if j.Code != RejectInvalid && j.Code != RejectUnsupported && j.Code != RejectTooLarge {
			return fmt.Errorf("%w: unknown rejection code", ErrResponse)
		}
	}
	for _, id := range r.Accepted {
		if _, err := tx.ExecContext(ctx, "DELETE FROM outbox WHERE uuid = ?", id.String()); err != nil {
			return err
		}
	}
	for _, j := range r.Rejected {
		if _, err := tx.ExecContext(ctx, "UPDATE outbox SET rejected = ? WHERE uuid = ?", j.Code, j.ID.String()); err != nil {
			return err
		}
	}
	return nil
}

// Renew starts a new stream, when the API already knows higher numbers: the
// database was restored from a backup. A new snapshot follows.
func Renew(ctx context.Context, tx *sql.Tx) error {
	_, err := tx.ExecContext(ctx, "UPDATE sync_state SET stream = ?, next_sweep = 0, next_snapshot = 0", uuid.NewV4().String())
	return err
}
