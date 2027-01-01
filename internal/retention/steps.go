package retention

import (
	"context"
	"database/sql"
	"encoding/json"
	"strconv"
	"time"
	"uuid"

	"github.com/creynal/msp-probe/internal/health"
	"github.com/creynal/msp-probe/internal/inventory"
	"github.com/creynal/msp-probe/internal/measure"
	"github.com/creynal/msp-probe/internal/outbox"
)

// step erases one kind of data, a chunk at a time.
type step struct {
	sacrifice bool // only until enough space is free
	run       func(*work) (more bool, err error)
}

type work struct {
	ctx context.Context
	tx  *sql.Tx
	now time.Time
}

func (w *work) before(age time.Duration) int64 { return w.now.Add(-age).UnixMilli() }

func (w *work) exec(query string, args ...any) (int64, error) {
	r, err := w.tx.ExecContext(w.ctx, query, args...)
	if err != nil {
		return 0, err
	}
	return r.RowsAffected()
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

var limited = " LIMIT " + itoa(chunk) + ")"

// erase returns a step that deletes the selected rows.
func erase(table, key, selection, loss string, sacrifice bool, age time.Duration) step {
	return step{sacrifice, func(w *work) (bool, error) {
		n, err := w.exec("DELETE FROM "+table+" WHERE "+key+" IN (SELECT "+key+" FROM "+table+" "+selection+limited, w.before(age))
		if err == nil && loss != "" {
			err = health.AddLoss(w.ctx, w.tx, loss, n, w.now)
		}
		return n == chunk, err
	}}
}

// expired is always erased: nothing is lost that the retention promised.
func expired() []step {
	return []step{
		erase("link_metrics", "id", "WHERE ended_at < ?1 AND queued = 1", "", false, keepHistory),
		erase("snmp_metrics", "id", "WHERE at < ?1", "", false, keepHistory),
		erase("throughput_metrics", "id", "WHERE at < ?1", "", false, keepHistory),
		erase("outbox", "seq", "WHERE rejected IS NOT NULL AND at < ?1", "", false, keepHistory),
		// Old values and services only once the same source gave another one:
		// some facts are only announced when a device starts.
		erase("observations", "id", `AS o WHERE last_observed < ?1 AND EXISTS (SELECT 1 FROM observations n
			WHERE n.device_id = o.device_id AND n.attribute = o.attribute AND n.source = o.source AND n.last_observed > o.last_observed)`, "", false, keepHistory),
		erase("device_services", "id", `AS o WHERE last_observed < ?1 AND EXISTS (SELECT 1 FROM device_services n
			WHERE n.device_id = o.device_id AND n.type = o.type AND n.source = o.source AND n.last_observed > o.last_observed)`, "", false, keepHistory),
		// A silent device keeps its addresses; a talking one forgets those
		// that it no longer uses, e.g. temporary IPv6 addresses.
		{false, func(w *work) (bool, error) {
			n, err := w.exec(`DELETE FROM device_identifiers WHERE id IN (SELECT i.id FROM device_identifiers i JOIN devices d ON d.id = i.device_id
				WHERE i.kind = 'ip' AND i.last_seen < d.last_seen - ?1 AND i.last_seen < ?2`+limited, keepHistory.Milliseconds(), w.before(keepHistory))
			return n == chunk, err
		}},
		// A private MAC address replaced for long by another card does not
		// come back: without this, each change would lengthen the list.
		erase("device_identifiers", "id", `AS i WHERE kind = 'mac' AND scope <> '' AND last_seen < ?1 AND EXISTS (SELECT 1 FROM device_identifiers n
			WHERE n.device_id = i.device_id AND n.kind = 'mac' AND n.last_seen > i.last_seen)`, "", false, keepPrivate),
		{false, (*work).forget},
	}
}

// listenedEnough is the time during which a segment must have been heard
// over the last seven days before the absence of its devices means anything.
// It protects them after a long stop, an unplugged cable or a wrong clock.
const listenedEnough = 5 * 24 * time.Hour

// forget erases the devices absent for long. The next whole inventory tells
// the API, which decides what to archive. A device with a strong identifier
// stays, except a computer that a working directory no longer mentions.
// Only private MAC addresses have a scope: a device without any identifier
// outside a scope, except its IP addresses, goes sooner.
func (w *work) forget() (bool, error) {
	if _, err := w.exec("CREATE TEMP TABLE IF NOT EXISTS gone (id INTEGER PRIMARY KEY)"); err != nil {
		return false, err
	}
	if _, err := w.exec("DELETE FROM temp.gone"); err != nil {
		return false, err
	}
	const size = 200 // each one has many rows elsewhere
	n, err := w.exec(`WITH heard AS (SELECT segment, sum(ended_at - max(started_at, ?2)) >= ?3 AS enough
			FROM listened WHERE ended_at > ?2 AND started_at <= ?4 GROUP BY segment)
		INSERT INTO temp.gone SELECT id FROM devices d WHERE merged_into IS NULL
			AND max(coalesce(last_seen, 0), coalesce(documented_at, 0)) < iif(
				EXISTS (SELECT 1 FROM device_identifiers i WHERE i.device_id = d.id AND i.kind <> 'ip' AND i.scope = ''), ?1, ?5)
			AND NOT EXISTS (SELECT 1 FROM device_identifiers i WHERE i.device_id = d.id AND i.kind NOT IN ('mac', 'ip')
				AND NOT (i.kind = 'ext:`+inventory.IDDirectory+`' AND EXISTS (SELECT 1 FROM collectors
					WHERE name = '`+health.Directory+`' AND state = '`+string(health.Healthy)+`' AND last_success BETWEEN ?2 AND ?4)))
			AND EXISTS (SELECT 1 FROM heard) AND NOT EXISTS (SELECT 1 FROM heard WHERE NOT enough)
			AND NOT EXISTS (SELECT 1 FROM device_identifiers i WHERE i.device_id = d.id AND i.kind = 'ip'
				AND i.scope NOT IN (SELECT segment FROM heard))
			AND NOT EXISTS (SELECT 1 FROM events e JOIN sync_state s WHERE e.device_id = d.id AND e.id > s.last_event)
		LIMIT `+itoa(size), w.before(keepDevices), w.before(keepHistory), listenedEnough.Milliseconds(), w.now.UnixMilli(), w.before(keepPrivate))
	if err != nil || n == 0 {
		return false, err
	}
	if _, err := w.exec("INSERT OR IGNORE INTO temp.gone SELECT id FROM devices WHERE merged_into IN (SELECT id FROM temp.gone)"); err != nil {
		return false, err
	}
	for _, table := range []string{"device_identifiers", "observations", "device_services", "identification_attempts", "events", "device_sync"} {
		if _, err := w.exec("DELETE FROM " + table + " WHERE device_id IN (SELECT id FROM temp.gone)"); err != nil {
			return false, err
		}
	}
	// The redirections first: they refer to the others.
	for _, condition := range []string{"merged_into IS NOT NULL AND ", ""} {
		if _, err := w.exec("DELETE FROM devices WHERE " + condition + "id IN (SELECT id FROM temp.gone)"); err != nil {
			return false, err
		}
	}
	return n == size, nil
}

// sacrifices are made in this order, only until enough space is free. The
// events device_new and device_merged are not among them.
func sacrifices() []step {
	pending := "WHERE rejected IS NULL AND type = '%'"
	of := func(kind string) string { return pending[:len(pending)-2] + kind + "'" }
	return []step{
		// Copies of what is in the queue, or local history.
		erase("snmp_metrics", "id", "WHERE at < ?1", health.LossLocalMeasure, true, keepDetails),
		erase("link_metrics", "id", "WHERE ended_at < ?1 AND queued = 1", health.LossLocalMeasure, true, keepDetails),
		compact(),
		// Only the latest state counts for the API.
		erase("outbox", "seq", of(outbox.TypeDeviceChanged)+" AND at < ?1 AND seq NOT IN (SELECT max(seq) FROM outbox "+
			of(outbox.TypeDeviceChanged)+" GROUP BY data ->> 'uuid')", health.LossDeviceState, true, keepDetails),
		// The API takes a stop that it never hears of for a crash.
		erase("outbox", "seq", of(outbox.TypeHealth)+" AND at < ?1 AND seq NOT IN (SELECT seq FROM outbox "+
			of(outbox.TypeHealth)+" AND data ->> '$.service.stopped_at' IS NOT NULL ORDER BY seq DESC LIMIT "+itoa(keepStops)+")", health.LossHealth, true, keepDetails),
		erase("outbox", "seq", of(outbox.TypeSample)+" AND at < ?1", health.LossSample, true, keepDetails),
		erase("outbox", "seq", of(outbox.TypeThroughput)+" AND at < ?1", health.LossThroughput, true, keepDetails),
		{true, oldestWindows},
		{true, reconcile},
	}
}

// oldestWindows gives up pending results, combined ones for what they hold.
func oldestWindows(w *work) (bool, error) {
	rows, err := w.tx.QueryContext(w.ctx, `DELETE FROM outbox WHERE seq IN (SELECT seq FROM outbox
		WHERE rejected IS NULL AND type = ? ORDER BY at, seq`+limited+" RETURNING coalesce(data ->> 'merged', 1)", outbox.TypeLinkWindow)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	var n, lost int64
	for ; rows.Next(); n++ {
		var windows int64
		if err := rows.Scan(&windows); err != nil {
			return false, err
		}
		lost += windows
	}
	if err := rows.Err(); err != nil {
		return false, err
	}
	rows.Close() // there is only one connection
	return n == chunk, health.AddLoss(w.ctx, w.tx, health.LossLinkWindow, lost, w.now)
}

// reconcile gives up the pending device states: a new inventory replaces
// them, once there is room for it.
func reconcile(w *work) (bool, error) {
	n, err := w.exec("DELETE FROM outbox WHERE seq IN (SELECT seq FROM outbox WHERE rejected IS NULL AND type IN (?, ?)"+limited,
		outbox.TypeDeviceChanged, outbox.TypeSnapshotPage)
	if err != nil || n == 0 {
		return false, err
	}
	if err := health.AddLoss(w.ctx, w.tx, health.LossDeviceState, n, w.now); err != nil {
		return false, err
	}
	_, err = w.exec("UPDATE sync_state SET next_sweep = 0, next_snapshot = 0")
	return n == chunk, err
}

// compact combines the pending windows of each link by hour.
func compact() step {
	var after int64 // number of the last event examined
	type key struct {
		link, path, protocol, target string
		hour                         int64
	}
	type group struct {
		numbers []int64
		windows []measure.Record
	}
	return step{true, func(w *work) (bool, error) {
		rows, err := w.tx.QueryContext(w.ctx, `SELECT seq, data FROM outbox WHERE type = ? AND seq > ? AND rejected IS NULL AND at < ?
			ORDER BY seq LIMIT ?`, outbox.TypeLinkWindow, after, w.before(keepDetails), readChunk)
		if err != nil {
			return false, err
		}
		defer rows.Close()
		var groups []*group
		last := make(map[key]*group)
		count := 0
		for rows.Next() {
			var seq int64
			var data []byte
			if err := rows.Scan(&seq, &data); err != nil {
				return false, err
			}
			count++
			after = seq
			var r measure.Record
			if err := json.Unmarshal(data, &r); err != nil {
				return false, err
			}
			k := key{r.Link, r.Path, string(r.Protocol), r.Target, r.Start.Unix() / 3600}
			g := last[k]
			// Never over a gap: the missing window may have been received.
			if g == nil || r.Merged > 0 || !g.windows[len(g.windows)-1].End.Equal(r.Start) {
				g = &group{}
				last[k], groups = g, append(groups, g)
			}
			g.numbers, g.windows = append(g.numbers, seq), append(g.windows, r)
		}
		if err := rows.Err(); err != nil {
			return false, err
		}
		rows.Close() // there is only one connection
		for _, g := range groups {
			if len(g.numbers) < 2 {
				continue
			}
			merged := measure.Merge(g.windows)
			text, err := json.Marshal(merged)
			if err != nil {
				return false, err
			}
			numbers, err := json.Marshal(g.numbers)
			if err != nil {
				return false, err
			}
			if _, err := w.exec("DELETE FROM outbox WHERE seq IN (SELECT value FROM json_each(?))", string(numbers)); err != nil {
				return false, err
			}
			// A new event: the first ones may have been received already.
			if _, err := w.exec("INSERT INTO outbox (uuid, type, at, data) VALUES (?, ?, ?, ?)",
				uuid.NewV4().String(), outbox.TypeLinkWindow, merged.End.UnixMilli(), string(text)); err != nil {
				return false, err
			}
			if err := health.AddLoss(w.ctx, w.tx, health.LossPrecision, int64(len(g.numbers)), w.now); err != nil {
				return false, err
			}
		}
		return count == readChunk, nil
	}}
}
