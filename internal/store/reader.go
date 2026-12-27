package store

import (
	"context"
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
)

// Reader consults the state without the writer lock, even while the service
// runs. It never creates, migrates or modifies the database.
type Reader struct {
	db    *sql.DB
	probe Identity
}

// OpenReadOnly opens an existing state directory.
func OpenReadOnly(ctx context.Context, dir string) (_ *Reader, err error) {
	path := filepath.Join(dir, databaseFile)
	if _, err := os.Stat(path); err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", sourceURL(path, url.Values{
		"mode":    {"ro"},
		"_pragma": {"busy_timeout(5000)", "query_only(1)"},
	}))
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	defer func() {
		if err != nil {
			db.Close()
		}
	}()

	var version int
	if err := db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return nil, fmt.Errorf("base %s : %w", path, err)
	}
	if version > len(migrations) {
		return nil, fmt.Errorf("base %s : %w", path, ErrNewerSchema)
	}
	if version < len(migrations) {
		return nil, fmt.Errorf("base %s : schéma ancien, démarrer le service pour la mettre à jour", path)
	}
	probe, err := loadIdentity(ctx, db)
	if err != nil {
		return nil, fmt.Errorf("identité de la sonde : %w", err)
	}
	return &Reader{db: db, probe: probe}, nil
}

// Probe returns the identity of this probe.
func (r *Reader) Probe() Identity { return r.probe }

// Close releases the database.
func (r *Reader) Close() error { return r.db.Close() }

// View runs fn on one consistent snapshot.
func (r *Reader) View(ctx context.Context, fn func(*sql.Tx) error) error {
	return inTx(ctx, r.db, fn)
}
