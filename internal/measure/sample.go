package measure

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"
)

// Sample is one reading of a managed device, compared with the previous one.
type Sample struct {
	Target    string    `json:"target"` // name in the configuration
	Address   string    `json:"address"`
	MAC       string    `json:"mac,omitempty"` // leads to the device in the inventory
	At        time.Time `json:"at"`
	Answered  bool      `json:"answered"`
	Cause     string    `json:"cause,omitempty"` // why not, see docs/measurements.md
	Uptime    int64     `json:"uptime_s,omitempty"`
	Restarted bool      `json:"restarted"`
	// ElapsedMS is the time covered by the counters, by the clock of the
	// device. Absent when there is nothing to compare with.
	ElapsedMS  int64  `json:"elapsed_ms,omitempty"`
	Interfaces []Port `json:"interfaces"` // working ones, and those that just changed
	Truncated  bool   `json:"truncated"`

	Printer *Printer `json:"printer,omitempty"`
	UPS     *UPS     `json:"ups,omitempty"`
}

// Printer is the state of a printer.
type Printer struct {
	Status   string   `json:"status"`
	Errors   []string `json:"errors"`
	Pages    *uint64  `json:"pages_total,omitempty"` // since it was made
	Supplies []Supply `json:"supplies"`
}

// Supply is a cartridge, a drum, or a container of waste.
type Supply struct {
	Name    string `json:"name"`
	Kind    string `json:"kind"`              // "consumed", "receptacle" or "other"
	Percent *int   `json:"percent,omitempty"` // what is left; absent when the printer does not know
}

// UPS is the state of an uninterruptible power supply.
type UPS struct {
	Output    string `json:"output"` // "mains", "battery", "bypass"...
	Battery   string `json:"battery"`
	Charge    *int   `json:"charge_percent,omitempty"`
	Load      *int   `json:"load_percent,omitempty"`
	Remaining *int64 `json:"remaining_min,omitempty"`
	OnBattery *int64 `json:"on_battery_s,omitempty"`
	Alarms    *int64 `json:"alarms,omitempty"`
}

// Port is one interface of the device. A counter that cannot be trusted is
// absent, never zero.
type Port struct {
	Index       int     `json:"index"`
	Name        string  `json:"name,omitempty"`
	Status      string  `json:"status"`
	SpeedBPS    uint64  `json:"speed_bps,omitempty"`
	InOctets    *uint64 `json:"in_octets,omitempty"`
	OutOctets   *uint64 `json:"out_octets,omitempty"`
	InErrors    *uint64 `json:"in_errors,omitempty"`
	OutErrors   *uint64 `json:"out_errors,omitempty"`
	InDiscards  *uint64 `json:"in_discards,omitempty"`
	OutDiscards *uint64 `json:"out_discards,omitempty"`
}

// SaveSamples stores samples inside the caller's transaction.
func SaveSamples(ctx context.Context, tx *sql.Tx, list []Sample) error {
	for _, s := range list {
		text, err := json.Marshal(s)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO snmp_metrics (target, at, data) VALUES (?, ?, ?)",
			s.Target, s.At.UnixMilli(), string(text)); err != nil {
			return err
		}
	}
	return nil
}

// LatestSamples returns the last sample saved for each target name.
func LatestSamples(ctx context.Context, tx *sql.Tx) (map[string]Sample, error) {
	return samples(ctx, tx, "SELECT data FROM snmp_metrics WHERE id IN (SELECT max(id) FROM snmp_metrics GROUP BY target)")
}

// LatestAnswers returns, for each target name, the last sample saved that
// has an answer.
func LatestAnswers(ctx context.Context, tx *sql.Tx) (map[string]Sample, error) {
	return samples(ctx, tx, "SELECT data FROM snmp_metrics WHERE id IN (SELECT max(id) FROM snmp_metrics WHERE data ->> 'answered' GROUP BY target)")
}

func samples(ctx context.Context, tx *sql.Tx, query string) (map[string]Sample, error) {
	rows, err := tx.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	latest := make(map[string]Sample)
	for rows.Next() {
		var text []byte
		var s Sample
		if err := rows.Scan(&text); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(text, &s); err != nil {
			return nil, err
		}
		latest[s.Target] = s
	}
	return latest, rows.Err()
}
