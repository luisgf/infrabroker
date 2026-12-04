package statedb

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/luisgf/infrabroker/internal/instancelock"
)

var testMigrations = []string{
	`CREATE TABLE t (id TEXT PRIMARY KEY, v INTEGER NOT NULL);`,
	`ALTER TABLE t ADD COLUMN extra TEXT;`,
}

func TestOpenMigratesFromZero(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.db")
	db, err := Open(path, testMigrations)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer db.Close()

	var version int
	if err := db.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		t.Fatal(err)
	}
	if version != len(testMigrations) {
		t.Errorf("user_version = %d, want %d", version, len(testMigrations))
	}
	if _, err := db.Exec("INSERT INTO t (id, v, extra) VALUES ('a', 1, 'x')"); err != nil {
		t.Errorf("schema must include every migration: %v", err)
	}
}

func TestOpenIsIdempotentAndPreservesData(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.db")
	db, err := Open(path, testMigrations[:1]) // old binary: schema v1
	if err != nil {
		t.Fatalf("Open v1: %v", err)
	}
	if _, err := db.Exec("INSERT INTO t (id, v) VALUES ('a', 1)"); err != nil {
		t.Fatal(err)
	}
	db.Close()

	// New binary applies only the pending migration and keeps the data.
	db, err = Open(path, testMigrations)
	if err != nil {
		t.Fatalf("Open v2: %v", err)
	}
	defer db.Close()
	var v int
	if err := db.QueryRow("SELECT v FROM t WHERE id = 'a'").Scan(&v); err != nil || v != 1 {
		t.Errorf("data must survive a migration: v=%d err=%v", v, err)
	}
}

func TestOpenRefusesNewerSchema(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.db")
	db, err := Open(path, testMigrations)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	db.Close()

	// An older binary (fewer migrations) must refuse the newer database.
	if _, err := Open(path, testMigrations[:1]); err == nil {
		t.Fatal("a schema from a newer binary must be refused (fail-closed)")
	}
}

func TestOpenCorruptFileFails(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.db")
	if err := os.WriteFile(path, []byte("this is not a sqlite database at all"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(path, testMigrations); err == nil {
		t.Fatal("a corrupt database file must fail Open (fail-closed)")
	}
}

// TestOpenRefusesSecondInstance: two owners of one state db would each keep
// their own in-memory freezes/grants/approvals and silently split them, so a
// second Open of the same database is refused while the first is open — and
// allowed again once it is closed (a restart).
func TestOpenRefusesSecondInstance(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.db")
	db, err := Open(path, testMigrations)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	_, err = Open(path, testMigrations)
	if !errors.Is(err, instancelock.ErrHeld) {
		t.Fatalf("a second Open of the same state db must be refused, got %v", err)
	}
	if !strings.Contains(err.Error(), ".state.db.lock") {
		t.Errorf("the refusal must name the lock path: %v", err)
	}

	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db, err = Open(path, testMigrations)
	if err != nil {
		t.Fatalf("Close must release the instance lock: %v", err)
	}
	db.Close()
}

// TestFailedOpenReleasesLock: a refused database (newer schema, corrupt file)
// must not leave the instance lock held behind it.
func TestFailedOpenReleasesLock(t *testing.T) {
	dir := t.TempDir()
	newer := filepath.Join(dir, "newer.db")
	db, err := Open(newer, testMigrations)
	if err != nil {
		t.Fatal(err)
	}
	db.Close()
	corrupt := filepath.Join(dir, "corrupt.db")
	if err := os.WriteFile(corrupt, []byte("this is not a sqlite database at all"), 0o600); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		path       string
		migrations []string
	}{{newer, testMigrations[:1]}, {corrupt, testMigrations}} {
		if _, err := Open(tc.path, tc.migrations); err == nil {
			t.Fatalf("Open(%s) must fail", tc.path)
		}
		l, err := instancelock.Acquire(tc.path)
		if err != nil {
			t.Fatalf("a failed Open of %s must release the instance lock: %v", tc.path, err)
		}
		l.Release()
	}
}
