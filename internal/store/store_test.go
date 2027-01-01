package store

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"uuid"
)

var testTime = time.Date(2026, 1, 2, 3, 4, 5, 6_000_000, time.UTC)

func testClock() time.Time { return testTime }

func mustOpen(t *testing.T, dir string, now func() time.Time) *Store {
	t.Helper()
	s, err := Open(t.Context(), dir, now)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func mustClose(t *testing.T, s *Store) {
	t.Helper()
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
}

func queryInt(t *testing.T, db *sql.DB, query string) int {
	t.Helper()
	var n int
	if err := db.QueryRowContext(t.Context(), query).Scan(&n); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	return n
}

func TestOpenCreatesPrivateState(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "nested", "state dir?#%41")
	s := mustOpen(t, dir, testClock)

	id := s.Probe()
	if _, err := uuid.Parse(id.UUID.String()); err != nil || id.UUID == uuid.Nil() {
		t.Errorf("invalid probe UUID %v: %v", id.UUID, err)
	}
	if !id.CreatedAt.Equal(testTime) || id.CreatedAt.Location() != time.UTC {
		t.Errorf("created at %v, want %v in UTC", id.CreatedAt, testTime)
	}

	// Force the WAL files to exist before checking permissions.
	if err := s.Update(t.Context(), func(tx *sql.Tx) error {
		_, err := tx.Exec("CREATE TABLE t (v INTEGER)")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(dir); err != nil || info.Mode().Perm() != 0o700 {
		t.Errorf("directory: %v, %v, want 0700", info.Mode(), err)
	}
	for _, name := range []string{"probe.db", "probe.db-wal", "probe.db-shm", "probe.lock"} {
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Error(err)
		} else if info.Mode().Perm() != 0o600 {
			t.Errorf("%s has mode %v, want 0600", name, info.Mode().Perm())
		}
	}
}

func TestPragmas(t *testing.T) {
	t.Parallel()
	s := mustOpen(t, t.TempDir()+"/s", testClock)
	var mode string
	if err := s.db.QueryRow("PRAGMA journal_mode").Scan(&mode); err != nil || mode != "wal" {
		t.Errorf("journal_mode = %q, %v", mode, err)
	}
	if queryInt(t, s.db, "PRAGMA foreign_keys") != 1 {
		t.Error("foreign keys are not enforced")
	}
	if queryInt(t, s.db, "PRAGMA busy_timeout") <= 0 {
		t.Error("no busy timeout")
	}
}

func TestReopenKeepsIdentity(t *testing.T) {
	t.Parallel()
	dir := t.TempDir() + "/s"
	first := mustOpen(t, dir, testClock)
	want := first.Probe()
	mustClose(t, first)

	second := mustOpen(t, dir, func() time.Time { return testTime.Add(time.Hour) })
	if got := second.Probe(); got != want {
		t.Errorf("identity changed: %+v, want %+v", got, want)
	}
	if n := queryInt(t, second.db, "SELECT count(*) FROM probe_state"); n != 1 {
		t.Errorf("%d identity rows, want 1", n)
	}

	other := mustOpen(t, t.TempDir()+"/s", testClock)
	if other.Probe().UUID == want.UUID {
		t.Error("two state directories share a UUID")
	}
}

func TestMigrateReplayIsNoOp(t *testing.T) {
	t.Parallel()
	s := mustOpen(t, t.TempDir()+"/s", testClock)
	want := s.Probe()
	for range 2 {
		if err := migrate(t.Context(), s.db, migrations); err != nil {
			t.Fatal(err)
		}
	}
	if v := queryInt(t, s.db, "PRAGMA user_version"); v != len(migrations) {
		t.Errorf("schema version %d, want %d", v, len(migrations))
	}
	got, err := loadIdentity(t.Context(), s.db)
	if err != nil || got != want {
		t.Errorf("identity %+v, %v, want %+v", got, err, want)
	}
}

func TestMigrateFailureLeavesPreviousVersion(t *testing.T) {
	t.Parallel()
	s := mustOpen(t, t.TempDir()+"/s", testClock)
	base := len(migrations)
	good := "CREATE TABLE added (v INTEGER); INSERT INTO added VALUES (1);"
	bad := "CREATE TABLE partial (v INTEGER); INSERT INTO added VALUES (2); INSERT INTO absent VALUES (1);"
	list := append(append([]string{}, migrations...), good, bad)

	if err := migrate(t.Context(), s.db, list); err == nil {
		t.Fatal("broken migration accepted")
	}
	if v := queryInt(t, s.db, "PRAGMA user_version"); v != base+1 {
		t.Errorf("schema version %d, want %d", v, base+1)
	}
	if n := queryInt(t, s.db, "SELECT count(*) FROM sqlite_schema WHERE name = 'partial'"); n != 0 {
		t.Error("failed migration left a table behind")
	}
	if n := queryInt(t, s.db, "SELECT count(*) FROM added"); n != 1 {
		t.Errorf("%d rows, want only the row of the successful migration", n)
	}

	// A corrected migration resumes where the failure stopped.
	list[base+1] = "INSERT INTO added VALUES (2);"
	if err := migrate(t.Context(), s.db, list); err != nil {
		t.Fatal(err)
	}
	if n := queryInt(t, s.db, "SELECT count(*) FROM added"); n != 2 {
		t.Errorf("%d rows after resuming, want 2", n)
	}
}

// The first version of the collectors stored sentences where codes are now.
func TestMigrateCauses(t *testing.T) {
	t.Parallel()
	dir := t.TempDir() + "/s"
	s := mustOpen(t, dir, testClock)
	if _, err := s.db.Exec(`ALTER TABLE collectors DROP COLUMN message;
		INSERT INTO collectors (name, state, cause, since) VALUES ('directory', 'denied', 'account refused', 1), ('link:a', 'unreachable', 'interface', 1);
		ALTER TABLE devices DROP COLUMN merge_rule; DROP TABLE identification_attempts; DROP INDEX link_metrics_waiting; ALTER TABLE link_metrics DROP COLUMN queued;
		PRAGMA user_version = 9`); err != nil {
		t.Fatal(err)
	}
	mustClose(t, s)
	s = mustOpen(t, dir, testClock)
	for name, want := range map[string][2]string{"directory": {"", "account refused"}, "link:a": {"interface", ""}} {
		var got [2]string
		if err := s.db.QueryRow("SELECT cause, message FROM collectors WHERE name = ?", name).Scan(&got[0], &got[1]); err != nil || got != want {
			t.Errorf("%s: %q, %v, want %q", name, got, err, want)
		}
	}
}

// The windows saved by a former version were already queued.
func TestMigrateWindows(t *testing.T) {
	t.Parallel()
	s := mustOpen(t, t.TempDir()+"/s", testClock)
	if _, err := s.db.Exec(`ALTER TABLE devices DROP COLUMN merge_rule; DROP TABLE identification_attempts; DROP INDEX link_metrics_waiting; ALTER TABLE link_metrics DROP COLUMN queued;
		INSERT INTO link_metrics (link, path, protocol, target, started_at, ended_at, complete, planned, received, expired, failed, causes)
			VALUES ('a', 'lan', 'icmp', 'x', 0, 1, 1, 1, 1, 0, 0, '{}');
		PRAGMA user_version = 10`); err != nil {
		t.Fatal(err)
	}
	if err := migrate(t.Context(), s.db, migrations); err != nil {
		t.Fatal(err)
	}
	if n := queryInt(t, s.db, "SELECT count(*) FROM link_metrics WHERE queued = 1"); n != 1 {
		t.Errorf("%d windows kept as queued, want 1", n)
	}
}

func TestOpenRefusesNewerSchema(t *testing.T) {
	t.Parallel()
	dir := t.TempDir() + "/s"
	s := mustOpen(t, dir, testClock)
	if _, err := s.db.Exec("PRAGMA user_version = 9999"); err != nil {
		t.Fatal(err)
	}
	mustClose(t, s)
	if _, err := Open(t.Context(), dir, testClock); !errors.Is(err, ErrNewerSchema) {
		t.Errorf("err = %v, want ErrNewerSchema", err)
	}
}

func TestUpdate(t *testing.T) {
	t.Parallel()
	dir := t.TempDir() + "/s"
	s := mustOpen(t, dir, testClock)
	insert := func(v int) func(*sql.Tx) error {
		return func(tx *sql.Tx) error {
			_, err := tx.Exec("INSERT INTO t VALUES (?)", v)
			return err
		}
	}
	if err := s.Update(t.Context(), func(tx *sql.Tx) error {
		if _, err := tx.Exec("CREATE TABLE t (v INTEGER)"); err != nil {
			return err
		}
		return insert(1)(tx)
	}); err != nil {
		t.Fatal(err)
	}

	boom := errors.New("boom")
	if err := s.Update(t.Context(), func(tx *sql.Tx) error {
		if err := insert(2)(tx); err != nil {
			return err
		}
		return boom
	}); !errors.Is(err, boom) {
		t.Errorf("err = %v, want boom", err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	if err := s.Update(ctx, func(tx *sql.Tx) error {
		defer cancel()
		return insert(3)(tx)
	}); err == nil {
		t.Error("cancelled transaction committed")
	}

	func() {
		defer func() {
			if recover() == nil {
				t.Error("panic swallowed")
			}
		}()
		s.Update(t.Context(), func(tx *sql.Tx) error {
			insert(4)(tx)
			panic("bug")
		})
	}()

	// Still usable, and only the committed row survives a restart.
	mustClose(t, s)
	s = mustOpen(t, dir, testClock)
	if n := queryInt(t, s.db, "SELECT sum(v) FROM t"); n != 1 {
		t.Errorf("sum = %d, want 1: a rolled back write is visible", n)
	}
}

func TestOpenRefusesSecondWriter(t *testing.T) {
	t.Parallel()
	dir := t.TempDir() + "/s"
	s := mustOpen(t, dir, testClock)
	if _, err := Open(t.Context(), dir, testClock); !errors.Is(err, ErrLocked) {
		t.Errorf("err = %v, want ErrLocked", err)
	}
	mustClose(t, s)
	mustOpen(t, dir, testClock)
}

func TestOpenRefusesUnsafeOrDamagedState(t *testing.T) {
	t.Parallel()
	shared := t.TempDir() + "/shared"
	if err := os.Mkdir(shared, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(t.Context(), shared, testClock); err == nil || !strings.Contains(err.Error(), "0700") {
		t.Errorf("shared directory: err = %v", err)
	}
	if entries, _ := os.ReadDir(shared); len(entries) != 0 {
		t.Errorf("refused directory was modified: %v", entries)
	}

	damaged := t.TempDir() + "/damaged"
	if err := os.Mkdir(damaged, 0o700); err != nil {
		t.Fatal(err)
	}
	content := []byte(strings.Repeat("not a database ", 100))
	path := filepath.Join(damaged, "probe.db")
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(t.Context(), damaged, testClock); err == nil {
		t.Error("damaged database accepted")
	}
	if got, _ := os.ReadFile(path); string(got) != string(content) {
		t.Error("damaged database was overwritten")
	}
}
