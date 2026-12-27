package store

import (
	"database/sql"
	"errors"
	"io/fs"
	"os"
	"strings"
	"testing"
)

func TestReader(t *testing.T) {
	t.Parallel()
	dir := t.TempDir() + "/s"
	s := mustOpen(t, dir, testClock)
	check := func(state string) {
		t.Helper()
		r, err := OpenReadOnly(t.Context(), dir)
		if err != nil {
			t.Fatalf("%s: %v", state, err)
		}
		defer r.Close()
		if r.Probe() != s.Probe() {
			t.Errorf("%s: identity %+v, want %+v", state, r.Probe(), s.Probe())
		}
		if err := r.View(t.Context(), func(tx *sql.Tx) error {
			_, err := tx.Exec("DELETE FROM probe_state")
			return err
		}); err == nil {
			t.Errorf("%s: reader modified the database", state)
		}
	}
	check("writer running")
	mustClose(t, s)
	before, _ := os.ReadFile(dir + "/probe.db")
	check("writer stopped")
	if after, _ := os.ReadFile(dir + "/probe.db"); string(after) != string(before) {
		t.Error("database file changed")
	}
	mustOpen(t, dir, testClock) // the reader left nothing blocking
}

func TestReaderNeverCreatesOrMigrates(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if _, err := OpenReadOnly(t.Context(), dir); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("missing database: err = %v", err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Errorf("files created: %v", entries)
	}

	for version, want := range map[int]string{1: "ancien", 9999: "plus récent"} {
		dir := t.TempDir() + "/s"
		s := mustOpen(t, dir, testClock)
		if _, err := s.db.Exec("PRAGMA user_version = " + map[int]string{1: "1", 9999: "9999"}[version]); err != nil {
			t.Fatal(err)
		}
		mustClose(t, s)
		if _, err := OpenReadOnly(t.Context(), dir); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("schema %d: err = %v", version, err)
		}
	}
}

func TestUpgradeFromFirstSchemaKeepsIdentity(t *testing.T) {
	t.Parallel()
	dir := t.TempDir() + "/s"
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", dataSource(dir+"/"+databaseFile))
	if err != nil {
		t.Fatal(err)
	}
	if err := migrate(t.Context(), db, migrations[:1]); err != nil {
		t.Fatal(err)
	}
	want, err := ensureIdentity(t.Context(), db, testClock)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if got := mustOpen(t, dir, testClock).Probe(); got != want {
		t.Errorf("identity %+v, want %+v", got, want)
	}
}
