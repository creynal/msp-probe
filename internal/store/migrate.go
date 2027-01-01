package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// ErrNewerSchema means the database was written by a more recent probe.
var ErrNewerSchema = errors.New("database schema newer than this program")

// migrations are applied in order; the schema version is the number applied.
// Never edit or reorder a released entry: append a new one.
var migrations = []string{
	`CREATE TABLE probe_state (
		id         INTEGER PRIMARY KEY CHECK (id = 1),
		probe_uuid TEXT    NOT NULL,
		created_at INTEGER NOT NULL -- Unix milliseconds, UTC
	) STRICT;`,

	// All dates are Unix milliseconds, UTC.
	`CREATE TABLE devices (
		id            INTEGER PRIMARY KEY,
		uuid          TEXT    NOT NULL UNIQUE,
		first_seen    INTEGER, -- on the LAN
		last_seen     INTEGER, -- on the LAN
		documented_at INTEGER, -- by a source that does not prove presence
		merged_into   INTEGER REFERENCES devices (id)
	) STRICT;
	CREATE INDEX devices_merged_into ON devices (merged_into) WHERE merged_into IS NOT NULL;

	CREATE TABLE device_identifiers (
		id         INTEGER PRIMARY KEY,
		device_id  INTEGER NOT NULL REFERENCES devices (id),
		kind       TEXT    NOT NULL, -- 'mac', 'ip' or 'ext:<kind>'
		scope      TEXT    NOT NULL, -- segment, empty when site-wide
		value      TEXT    NOT NULL,
		first_seen INTEGER NOT NULL,
		last_seen  INTEGER NOT NULL,
		UNIQUE (kind, scope, value, device_id)
	) STRICT;
	CREATE INDEX device_identifiers_device ON device_identifiers (device_id);

	CREATE TABLE observations (
		id             INTEGER PRIMARY KEY,
		device_id      INTEGER NOT NULL REFERENCES devices (id),
		attribute      TEXT    NOT NULL,
		source         TEXT    NOT NULL,
		value          TEXT    NOT NULL,
		confidence     INTEGER NOT NULL,
		rule           TEXT    NOT NULL,
		first_observed INTEGER NOT NULL,
		last_observed  INTEGER NOT NULL,
		UNIQUE (device_id, attribute, source, value)
	) STRICT;`,

	`CREATE TABLE device_services (
		id             INTEGER PRIMARY KEY,
		device_id      INTEGER NOT NULL REFERENCES devices (id),
		type           TEXT    NOT NULL,
		instance       TEXT    NOT NULL,
		source         TEXT    NOT NULL,
		properties     TEXT    NOT NULL, -- JSON object
		first_observed INTEGER NOT NULL,
		last_observed  INTEGER NOT NULL,
		UNIQUE (device_id, type, instance, source)
	) STRICT;`,

	`CREATE TABLE events (
		id        INTEGER PRIMARY KEY,
		uuid      TEXT    NOT NULL UNIQUE,
		type      TEXT    NOT NULL, -- 'device_new'
		device_id INTEGER NOT NULL REFERENCES devices (id),
		at        INTEGER NOT NULL,
		UNIQUE (type, device_id)
	) STRICT;
	CREATE INDEX events_at ON events (at);

	CREATE TABLE service_state (
		id           INTEGER PRIMARY KEY CHECK (id = 1),
		version      TEXT    NOT NULL,
		started_at   INTEGER NOT NULL,
		heartbeat_at INTEGER NOT NULL,
		stopped_at   INTEGER, -- absent while running and after a crash
		frames       INTEGER NOT NULL,
		rejected     INTEGER NOT NULL,
		lost         INTEGER NOT NULL
	) STRICT;

	CREATE TABLE collectors (
		name         TEXT    PRIMARY KEY,
		state        TEXT    NOT NULL,
		cause        TEXT    NOT NULL,
		since        INTEGER NOT NULL,
		last_success INTEGER
	) STRICT;

	-- Periods during which frames were really received.
	CREATE TABLE listened (
		id         INTEGER PRIMARY KEY,
		segment    TEXT    NOT NULL,
		started_at INTEGER NOT NULL,
		ended_at   INTEGER NOT NULL,
		UNIQUE (segment, started_at)
	) STRICT;`,

	// Durations are nanoseconds; see docs/measurements.md. A clock set back may
	// repeat a period, hence no uniqueness.
	`CREATE TABLE link_metrics (
		id         INTEGER PRIMARY KEY,
		link       TEXT    NOT NULL,
		path       TEXT    NOT NULL,
		protocol   TEXT    NOT NULL,
		target     TEXT    NOT NULL,
		started_at INTEGER NOT NULL,
		ended_at   INTEGER NOT NULL,
		complete   INTEGER NOT NULL,
		planned    INTEGER NOT NULL,
		received   INTEGER NOT NULL,
		expired    INTEGER NOT NULL,
		failed     INTEGER NOT NULL,
		rtt_min    INTEGER, -- absent without a valid answer
		rtt_median INTEGER,
		rtt_p95    INTEGER,
		rtt_max    INTEGER,
		variation  INTEGER, -- absent with fewer than two
		causes     TEXT    NOT NULL -- JSON object
	) STRICT;
	CREATE INDEX link_metrics_link ON link_metrics (link, id);
	CREATE INDEX link_metrics_end ON link_metrics (ended_at);`,

	// See docs/ingestion.md. AUTOINCREMENT never reuses a number, even once
	// the acknowledged events are deleted.
	`CREATE TABLE outbox (
		seq      INTEGER PRIMARY KEY AUTOINCREMENT,
		uuid     TEXT    NOT NULL UNIQUE,
		type     TEXT    NOT NULL,
		at       INTEGER NOT NULL,
		data     TEXT    NOT NULL, -- JSON object
		rejected TEXT              -- code given by the API; never sent again
	) STRICT;
	CREATE INDEX outbox_rejected ON outbox (seq) WHERE rejected IS NOT NULL;

	CREATE TABLE sync_state (
		id            INTEGER PRIMARY KEY CHECK (id = 1),
		stream        TEXT    NOT NULL, -- scope of the sequence numbers
		last_event    INTEGER NOT NULL, -- last row of events queued
		next_sweep    INTEGER NOT NULL,
		next_snapshot INTEGER NOT NULL
	) STRICT;

	-- What the queue last said about each device.
	CREATE TABLE device_sync (
		device_id INTEGER PRIMARY KEY REFERENCES devices (id),
		digest    TEXT    NOT NULL
	) STRICT;`,

	// What the storage limit cost. Counting and searching the queue by type
	// must not read the content of every event.
	`CREATE TABLE losses (
		kind    TEXT    PRIMARY KEY,
		count   INTEGER NOT NULL,
		last_at INTEGER NOT NULL
	) STRICT;
	CREATE INDEX outbox_type ON outbox (type, seq);`,

	`CREATE TABLE snmp_metrics (
		id     INTEGER PRIMARY KEY,
		target TEXT    NOT NULL,
		at     INTEGER NOT NULL,
		data   TEXT    NOT NULL -- JSON object, see docs/measurements.md
	) STRICT;
	CREATE INDEX snmp_metrics_target ON snmp_metrics (target, id);
	CREATE INDEX snmp_metrics_at ON snmp_metrics (at);`,

	`CREATE TABLE throughput_metrics (
		id     INTEGER PRIMARY KEY,
		target TEXT    NOT NULL,
		at     INTEGER NOT NULL,
		data   TEXT    NOT NULL -- JSON object, see docs/measurements.md
	) STRICT;
	CREATE INDEX throughput_metrics_target ON throughput_metrics (target, id);
	CREATE INDEX throughput_metrics_at ON throughput_metrics (at);`,

	// The cause was a sentence, except for the measurements.
	`ALTER TABLE collectors ADD COLUMN message TEXT NOT NULL DEFAULT '';
	UPDATE collectors SET message = cause, cause = ''
		WHERE name NOT LIKE 'link:%' AND name NOT LIKE 'throughput:%';`,

	// Windows are grouped before they are queued for the API. Those already
	// there were queued one by one.
	`ALTER TABLE link_metrics ADD COLUMN queued INTEGER NOT NULL DEFAULT 1;
	CREATE INDEX link_metrics_waiting ON link_metrics (link, id) WHERE queued = 0;`,

	// The last contact with each service of a device, whatever the answer.
	`CREATE TABLE identification_attempts (
		device_id INTEGER NOT NULL REFERENCES devices (id),
		protocol  TEXT    NOT NULL,
		at        INTEGER NOT NULL,
		outcome   TEXT    NOT NULL,
		PRIMARY KEY (device_id, protocol)
	) STRICT;`,

	// Why the device was merged; absent for a merge made before.
	`ALTER TABLE devices ADD COLUMN merge_rule TEXT;`,
}

// migrate brings the schema up to date. Each migration and its version
// number are committed together, so an interruption is safe to replay.
func migrate(ctx context.Context, db *sql.DB, list []string) error {
	var version int
	if err := db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return err
	}
	if version > len(list) {
		return fmt.Errorf("%w (version %d, maximum %d)", ErrNewerSchema, version, len(list))
	}
	for i := version; i < len(list); i++ {
		err := inTx(ctx, db, func(tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, list[i]); err != nil {
				return err
			}
			_, err := tx.ExecContext(ctx, fmt.Sprintf("PRAGMA user_version = %d", i+1))
			return err
		})
		if err != nil {
			return fmt.Errorf("migration %d: %w", i+1, err)
		}
	}
	return nil
}
