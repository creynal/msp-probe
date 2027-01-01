package measure

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"
)

// Record is one window of one link.
type Record struct {
	Link     string   `json:"link"`
	Path     string   `json:"path"`
	Protocol Protocol `json:"protocol"`
	Target   string   `json:"target"`
	Aggregate
}

// Save stores records inside the caller's transaction. They wait there to be
// queued for the API, see outbox.Record, or for KeepLocal.
func Save(ctx context.Context, tx *sql.Tx, records []Record) error {
	for _, r := range records {
		causes := []byte("{}")
		if len(r.Causes) > 0 {
			var err error
			if causes, err = json.Marshal(r.Causes); err != nil {
				return err
			}
		}
		var lowest, median, p95, highest, variation any
		if r.RTT != nil {
			lowest, median, p95, highest = int64(r.RTT.Min), int64(r.RTT.Median), int64(r.RTT.P95), int64(r.RTT.Max)
			if r.RTT.Variation != nil {
				variation = int64(*r.RTT.Variation)
			}
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO link_metrics (link, path, protocol, target, started_at, ended_at, complete,
			planned, received, expired, failed, rtt_min, rtt_median, rtt_p95, rtt_max, variation, causes, queued)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)`,
			r.Link, r.Path, string(r.Protocol), r.Target, r.Start.UnixMilli(), r.End.UnixMilli(), r.Complete,
			r.Planned, r.Received, r.Expired, r.Failed, lowest, median, p95, highest, variation, string(causes)); err != nil {
			return err
		}
	}
	return nil
}

const columns = `id, link, path, protocol, target, started_at, ended_at, complete,
	planned, received, expired, failed, rtt_min, rtt_median, rtt_p95, rtt_max, variation, causes`

// Latest returns the last window saved for each link name, among those
// during which a probe was planned.
func Latest(ctx context.Context, tx *sql.Tx) (map[string]Record, error) {
	list, err := read(ctx, tx, "WHERE id IN (SELECT max(id) FROM link_metrics WHERE planned > 0 GROUP BY link)")
	latest := make(map[string]Record)
	for _, s := range list {
		latest[s.Link] = s.Record
	}
	return latest, err
}

// Stored is a window in the database.
type Stored struct {
	ID int64
	Record
}

// Waiting returns the windows not queued for the API yet, link by link, in
// the order in which they were saved.
func Waiting(ctx context.Context, tx *sql.Tx) ([]Stored, error) {
	return read(ctx, tx, "WHERE queued = 0 ORDER BY link, id")
}

// LastQueued returns the last window of a link that was queued, if any.
func LastQueued(ctx context.Context, tx *sql.Tx, link string) (Record, error) {
	list, err := read(ctx, tx, "WHERE link = ? AND queued = 1 AND planned > 0 ORDER BY id DESC LIMIT 1", link)
	if len(list) == 0 {
		return Record{}, err
	}
	return list[0].Record, err
}

// MarkQueued tells that these windows need nothing more.
func MarkQueued(ctx context.Context, tx *sql.Tx, list []Stored) error {
	for _, s := range list {
		if _, err := tx.ExecContext(ctx, "UPDATE link_metrics SET queued = 1 WHERE id = ?", s.ID); err != nil {
			return err
		}
	}
	return nil
}

// KeepLocal tells that nobody will queue the windows saved so far.
func KeepLocal(ctx context.Context, tx *sql.Tx) error {
	_, err := tx.ExecContext(ctx, "UPDATE link_metrics SET queued = 1 WHERE queued = 0")
	return err
}

func read(ctx context.Context, tx *sql.Tx, selection string, args ...any) ([]Stored, error) {
	rows, err := tx.QueryContext(ctx, "SELECT "+columns+" FROM link_metrics "+selection, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []Stored
	for rows.Next() {
		var r Stored
		var start, end int64
		var lowest, median, p95, highest, variation sql.Null[int64]
		var causes string
		if err := rows.Scan(&r.ID, &r.Link, &r.Path, &r.Protocol, &r.Target, &start, &end, &r.Complete,
			&r.Planned, &r.Received, &r.Expired, &r.Failed, &lowest, &median, &p95, &highest, &variation, &causes); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(causes), &r.Causes); err != nil {
			return nil, err
		}
		r.Start, r.End = time.UnixMilli(start).UTC(), time.UnixMilli(end).UTC()
		if lowest.Valid {
			r.RTT = &RTT{Min: time.Duration(lowest.V), Median: time.Duration(median.V), P95: time.Duration(p95.V), Max: time.Duration(highest.V)}
			if variation.Valid {
				v := time.Duration(variation.V)
				r.RTT.Variation = &v
			}
		}
		r.derive()
		list = append(list, r)
	}
	return list, rows.Err()
}
