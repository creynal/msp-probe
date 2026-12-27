package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// ErrNewerSchema means the database was written by a more recent probe.
var ErrNewerSchema = errors.New("schéma de base plus récent que ce binaire")

// migrations are applied in order; the schema version is the number applied.
// Never edit or reorder a released entry: append a new one.
var migrations = []string{
	`CREATE TABLE probe_state (
		id         INTEGER PRIMARY KEY CHECK (id = 1),
		probe_uuid TEXT    NOT NULL,
		created_at INTEGER NOT NULL -- Unix milliseconds, UTC
	) STRICT;`,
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
			return fmt.Errorf("migration %d : %w", i+1, err)
		}
	}
	return nil
}
