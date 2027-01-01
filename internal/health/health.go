// Package health stores what the service knows about itself: whether it
// runs, the state of its collectors and when it could really observe.
package health

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/creynal/msp-probe/internal/inventory"
)

// State of a collector.
type State string

const (
	Healthy     State = "healthy"
	Partial     State = "partial"     // some of the work failed
	Unreachable State = "unreachable" // interface or server not available
	Denied      State = "denied"      // missing right or refused account
	Disabled    State = "disabled"    // not configured, or outside its hours
	Pending     State = "pending"     // configured, no result yet, or waiting for a person
)

// Collector names. A capture is named after its interface, a measurement
// after its link.
const (
	CapturePrefix    = "capture:"
	KnownDevices     = "known_devices"
	Discovery        = "discovery"
	ReverseDNS       = "reverse_dns"
	Directory        = "directory"
	DHCPWindows      = "dhcp_windows"
	Identification   = "identification"
	Sync             = "sync" // transmission to the API
	SNMPPrefix       = "snmp:"
	ThroughputPrefix = "throughput:"
	LinkPrefix       = "link:" // healthy when probes leave, whatever the target answers
)

// Collector is the last known state of one collector.
type Collector struct {
	Name        string     `json:"name"`
	State       State      `json:"state"`
	Cause       string     `json:"cause,omitempty"`   // stable code
	Message     string     `json:"message,omitempty"` // for people, never sent
	Since       time.Time  `json:"since,omitzero"`    // absent if disabled or pending
	LastSuccess *time.Time `json:"last_success"`      // last frame for a capture
}

// Service describes the current or last run.
type Service struct {
	Version   string    `json:"version"`
	StartedAt time.Time `json:"started_at"`
	// MachineUptime, in seconds when the service started, tells a crash of
	// the service from a restart of the machine. Only sent: nil if unknown,
	// and when read from the database.
	MachineUptime *int64     `json:"machine_uptime_at_start_s,omitempty"`
	Heartbeat     time.Time  `json:"heartbeat_at"`
	StoppedAt     *time.Time `json:"stopped_at"` // absent after a crash
	Frames        uint64     `json:"frames"`
	Rejected      uint64     `json:"rejected"`
	Lost          uint64     `json:"lost"`
}

// Listened is a period during which a segment was heard without a long gap.
type Listened struct {
	Segment string
	inventory.Interval
}

// Snapshot is what the running service saves periodically.
type Snapshot struct {
	Service    Service
	Collectors []Collector
	Listened   []Listened
}

// keepListened covers the local history target.
const keepListened = 7 * 24 * time.Hour

// Record saves a snapshot inside the caller's transaction.
func Record(ctx context.Context, tx *sql.Tx, s Snapshot) error {
	exec := func(query string, args ...any) error {
		_, err := tx.ExecContext(ctx, query, args...)
		return err
	}
	v := s.Service
	if err := exec(`INSERT INTO service_state (id, version, started_at, heartbeat_at, stopped_at, frames, rejected, lost)
		VALUES (1, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (id) DO UPDATE SET
		version = excluded.version, started_at = excluded.started_at, heartbeat_at = excluded.heartbeat_at,
		stopped_at = excluded.stopped_at, frames = excluded.frames, rejected = excluded.rejected, lost = excluded.lost`,
		v.Version, v.StartedAt.UnixMilli(), v.Heartbeat.UnixMilli(), millis(v.StoppedAt),
		int64(v.Frames), int64(v.Rejected), int64(v.Lost)); err != nil {
		return err
	}
	for _, c := range s.Collectors {
		// A success from a previous run remains the last known one.
		if err := exec(`INSERT INTO collectors (name, state, cause, message, since, last_success) VALUES (?, ?, ?, ?, ?, ?)
			ON CONFLICT (name) DO UPDATE SET state = excluded.state, cause = excluded.cause, message = excluded.message, since = excluded.since,
			last_success = coalesce(excluded.last_success, last_success)`,
			c.Name, string(c.State), c.Cause, c.Message, c.Since.UnixMilli(), millis(c.LastSuccess)); err != nil {
			return err
		}
	}
	for _, l := range s.Listened {
		if err := exec(`INSERT INTO listened (segment, started_at, ended_at) VALUES (?, ?, ?)
			ON CONFLICT (segment, started_at) DO UPDATE SET ended_at = max(ended_at, excluded.ended_at)`,
			l.Segment, l.Start.UnixMilli(), l.End.UnixMilli()); err != nil {
			return err
		}
	}
	return exec("DELETE FROM listened WHERE ended_at < ?", v.Heartbeat.Add(-keepListened).UnixMilli())
}

// ErrNeverRan means that the service has not saved anything yet.
var ErrNeverRan = errors.New("the service has not recorded anything yet")

// Read returns the last saved service and collector states.
func Read(ctx context.Context, tx *sql.Tx) (Service, map[string]Collector, error) {
	var v Service
	var started, heartbeat, frames, rejected, lost int64
	var stopped sql.Null[int64]
	err := tx.QueryRowContext(ctx, "SELECT version, started_at, heartbeat_at, stopped_at, frames, rejected, lost FROM service_state").
		Scan(&v.Version, &started, &heartbeat, &stopped, &frames, &rejected, &lost)
	if errors.Is(err, sql.ErrNoRows) {
		return v, nil, ErrNeverRan
	}
	if err != nil {
		return v, nil, err
	}
	v.StartedAt, v.Heartbeat, v.StoppedAt = date(started), date(heartbeat), optional(stopped)
	v.Frames, v.Rejected, v.Lost = uint64(frames), uint64(rejected), uint64(lost)

	rows, err := tx.QueryContext(ctx, "SELECT name, state, cause, message, since, last_success FROM collectors")
	if err != nil {
		return v, nil, err
	}
	defer rows.Close()
	collectors := make(map[string]Collector)
	for rows.Next() {
		var c Collector
		var since int64
		var success sql.Null[int64]
		if err := rows.Scan(&c.Name, &c.State, &c.Cause, &c.Message, &since, &success); err != nil {
			return v, nil, err
		}
		c.Since, c.LastSuccess = date(since), optional(success)
		collectors[c.Name] = c
	}
	return v, collectors, rows.Err()
}

// ReadListened returns the listening periods by segment.
func ReadListened(ctx context.Context, tx *sql.Tx) (map[string][]inventory.Interval, error) {
	rows, err := tx.QueryContext(ctx, "SELECT segment, started_at, ended_at FROM listened ORDER BY segment, started_at")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	listened := make(map[string][]inventory.Interval)
	for rows.Next() {
		var segment string
		var start, end int64
		if err := rows.Scan(&segment, &start, &end); err != nil {
			return nil, err
		}
		listened[segment] = append(listened[segment], inventory.Interval{Start: date(start), End: date(end)})
	}
	return listened, rows.Err()
}

func date(ms int64) time.Time { return time.UnixMilli(ms).UTC() }

func millis(t *time.Time) any {
	if t == nil {
		return nil
	}
	return t.UnixMilli()
}

func optional(ms sql.Null[int64]) *time.Time {
	if !ms.Valid {
		return nil
	}
	t := date(ms.V)
	return &t
}
