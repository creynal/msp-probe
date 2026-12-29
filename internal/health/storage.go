package health

import (
	"context"
	"database/sql"
	"time"
)

// Level of the local storage.
type Level string

const (
	LevelNormal   Level = "normal"
	LevelHigh     Level = "high"     // the oldest details are given up
	LevelCritical Level = "critical" // only the presence of known devices is recorded
)

// Storage tells how full the storage is and what its limit cost so far.
type Storage struct {
	Level      Level  `json:"level"`
	DiskFull   bool   `json:"disk_full"` // the disk itself lacks space, not the quota
	UsedBytes  int64  `json:"used_bytes"`
	LimitBytes int64  `json:"limit_bytes"`
	Losses     []Loss `json:"losses"`
}

// Kinds of losses.
const (
	LossLinkWindow   = "link_window"   // results never transmitted
	LossSample       = "snmp_sample"   // readings never transmitted
	LossThroughput   = "throughput"    // tests never transmitted
	LossHealth       = "health"        // states of the probe never transmitted
	LossDeviceState  = "device_state"  // made up for by a whole inventory
	LossLocalMeasure = "local_measure" // local copy erased early
	LossObservation  = "observation"   // refused, or reduced to a presence
	LossPrecision    = "precision"     // windows combined into longer ones
)

// Loss counts what was given up since the installation.
type Loss struct {
	Kind  string    `json:"kind"`
	Count int64     `json:"count"`
	Last  time.Time `json:"last_at"`
}

// AddLoss counts a loss in the transaction that causes it.
func AddLoss(ctx context.Context, tx *sql.Tx, kind string, count int64, at time.Time) error {
	if count == 0 {
		return nil
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO losses (kind, count, last_at) VALUES (?, ?, ?)
		ON CONFLICT (kind) DO UPDATE SET count = count + excluded.count, last_at = excluded.last_at`, kind, count, at.UnixMilli())
	return err
}

// ReadLosses returns every loss counted so far.
func ReadLosses(ctx context.Context, tx *sql.Tx) ([]Loss, error) {
	rows, err := tx.QueryContext(ctx, "SELECT kind, count, last_at FROM losses ORDER BY kind")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	list := []Loss{}
	for rows.Next() {
		var l Loss
		var at int64
		if err := rows.Scan(&l.Kind, &l.Count, &at); err != nil {
			return nil, err
		}
		l.Last = date(at)
		list = append(list, l)
	}
	return list, rows.Err()
}
