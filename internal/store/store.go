// Package store persists the probe state in a local SQLite database.
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"syscall"
	"time"
	"uuid"

	"modernc.org/sqlite" // also registers the "sqlite" driver
)

const (
	databaseFile = "probe.db"
	lockFile     = "probe.lock"

	// journalLimit is the size to which the WAL returns after a peak.
	journalLimit = 4 << 20

	sqliteFull = 13 // SQLITE_FULL
)

// ErrLocked means another process already writes to the state directory.
var ErrLocked = errors.New("répertoire d'état déjà utilisé par une autre instance")

// Store is the single writer of a state directory.
type Store struct {
	db    *sql.DB
	lock  *os.File
	probe Identity
}

// Identity is generated once and survives restarts and upgrades.
type Identity struct {
	UUID      uuid.UUID
	CreatedAt time.Time
}

// Open creates or reopens the state directory, applies pending migrations
// and loads the probe identity. The clock only dates a new identity.
func Open(ctx context.Context, dir string, now func() time.Time) (_ *Store, err error) {
	if err := prepareDir(dir); err != nil {
		return nil, err
	}
	lock, err := acquireLock(filepath.Join(dir, lockFile))
	if err != nil {
		return nil, err
	}
	s := &Store{lock: lock}
	defer func() {
		if err != nil {
			s.Close()
		}
	}()

	path := filepath.Join(dir, databaseFile)
	// SQLite gives its WAL files the permissions of the main file.
	if err := createPrivate(path); err != nil {
		return nil, err
	}
	if s.db, err = sql.Open("sqlite", dataSource(path)); err != nil {
		return nil, err
	}
	s.db.SetMaxOpenConns(1)

	if err := migrate(ctx, s.db, migrations); err != nil {
		return nil, fmt.Errorf("base %s : %w", path, err)
	}
	if s.probe, err = ensureIdentity(ctx, s.db, now); err != nil {
		return nil, fmt.Errorf("identité de la sonde : %w", err)
	}
	return s, nil
}

// Probe returns the identity of this probe.
func (s *Store) Probe() Identity { return s.probe }

// Close releases the database, then the directory lock.
func (s *Store) Close() error {
	var errs []error
	if s.db != nil {
		errs = append(errs, s.db.Close())
		s.db = nil
	}
	if s.lock != nil {
		errs = append(errs, s.lock.Close())
		s.lock = nil
	}
	return errors.Join(errs...)
}

// IsFull reports whether a write failed for lack of space, on the disk or
// within the limit set for the database.
func IsFull(err error) bool {
	e, ok := errors.AsType[*sqlite.Error](err)
	return ok && e.Code()&0xff == sqliteFull
}

// Update runs fn in one transaction. Nothing is kept unless fn succeeds
// and the commit completes.
func (s *Store) Update(ctx context.Context, fn func(*sql.Tx) error) error {
	return inTx(ctx, s.db, fn)
}

func inTx(ctx context.Context, db *sql.DB, fn func(*sql.Tx) error) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() // no effect after a commit; also covers panics
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

func ensureIdentity(ctx context.Context, db *sql.DB, now func() time.Time) (Identity, error) {
	id, err := loadIdentity(ctx, db)
	if !errors.Is(err, sql.ErrNoRows) {
		return id, err
	}
	if _, err := db.ExecContext(ctx, "INSERT INTO probe_state (id, probe_uuid, created_at) VALUES (1, ?, ?)",
		uuid.NewV4().String(), now().UnixMilli()); err != nil {
		return Identity{}, err
	}
	// synchronous=NORMAL may lose the last commits on power failure. The
	// identity must not change once used, so flush it to the main file now.
	if _, err := db.ExecContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE)"); err != nil {
		return Identity{}, err
	}
	return loadIdentity(ctx, db)
}

func loadIdentity(ctx context.Context, db *sql.DB) (Identity, error) {
	var text string
	var created int64
	if err := db.QueryRowContext(ctx, "SELECT probe_uuid, created_at FROM probe_state WHERE id = 1").Scan(&text, &created); err != nil {
		return Identity{}, err
	}
	id, err := uuid.Parse(text)
	if err != nil {
		return Identity{}, err
	}
	return Identity{UUID: id, CreatedAt: time.UnixMilli(created).UTC()}, nil
}

func dataSource(path string) string {
	return sourceURL(path, url.Values{
		"_pragma": {
			"busy_timeout(5000)",
			"foreign_keys(1)",
			"journal_mode(WAL)",
			"synchronous(NORMAL)", // fewer syncs, to spare SD cards
			fmt.Sprintf("journal_size_limit(%d)", journalLimit),
		},
		"_txlock": {"immediate"},
	})
}

func sourceURL(path string, query url.Values) string {
	return (&url.URL{Scheme: "file", Path: path, RawQuery: query.Encode()}).String()
}

// prepareDir creates a private directory, or refuses an existing one that
// other users can access. It never changes permissions it did not set.
func prepareDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	info, err := os.Stat(dir)
	if err != nil {
		return err
	}
	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		return fmt.Errorf("répertoire d'état %s accessible à d'autres comptes (mode %04o), 0700 attendu", dir, perm)
	}
	return nil
}

func createPrivate(path string) error {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	return errors.Join(f.Chmod(0o600), f.Close())
}

// acquireLock relies on the kernel releasing the lock when a process dies.
func acquireLock(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, ErrLocked
		}
		return nil, fmt.Errorf("verrou %s : %w", path, err)
	}
	return f, nil
}
