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

// Save stores records inside the caller's transaction.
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
			planned, received, expired, failed, rtt_min, rtt_median, rtt_p95, rtt_max, variation, causes)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			r.Link, r.Path, string(r.Protocol), r.Target, r.Start.UnixMilli(), r.End.UnixMilli(), r.Complete,
			r.Planned, r.Received, r.Expired, r.Failed, lowest, median, p95, highest, variation, string(causes)); err != nil {
			return err
		}
	}
	return nil
}

// Latest returns the last window saved for each link name.
func Latest(ctx context.Context, tx *sql.Tx) (map[string]Record, error) {
	rows, err := tx.QueryContext(ctx, `SELECT link, path, protocol, target, started_at, ended_at, complete,
		planned, received, expired, failed, rtt_min, rtt_median, rtt_p95, rtt_max, variation, causes
		FROM link_metrics WHERE id IN (SELECT max(id) FROM link_metrics GROUP BY link)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	latest := make(map[string]Record)
	for rows.Next() {
		var r Record
		var start, end int64
		var lowest, median, p95, highest, variation sql.Null[int64]
		var causes string
		if err := rows.Scan(&r.Link, &r.Path, &r.Protocol, &r.Target, &start, &end, &r.Complete,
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
		latest[r.Link] = r
	}
	return latest, rows.Err()
}
