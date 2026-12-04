package instancelock

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// helperEnv makes the test binary act as a second process: it acquires the
// lock for the named target, reports the result on stdout and exits — holding
// the lock until exit when helperHoldEnv is set, so the parent can observe the
// kernel releasing it.
const (
	helperEnv     = "INSTANCELOCK_TEST_TARGET"
	helperHoldEnv = "INSTANCELOCK_TEST_EXIT_HOLDING"
)

func TestMain(m *testing.M) {
	if target := os.Getenv(helperEnv); target != "" {
		l, err := Acquire(target)
		if err != nil {
			fmt.Println("REFUSED:", err)
			os.Exit(3)
		}
		fmt.Println("ACQUIRED")
		if os.Getenv(helperHoldEnv) == "" {
			l.Release()
		}
		os.Exit(0) // with helperHoldEnv: exit without Release (crash-like)
	}
	os.Exit(m.Run())
}

// runHelper acquires the lock for target in a separate process.
func runHelper(t *testing.T, target string, exitHolding bool) (string, int) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^$")
	cmd.Env = append(os.Environ(), helperEnv+"="+target)
	if exitHolding {
		cmd.Env = append(cmd.Env, helperHoldEnv+"=1")
	}
	out, err := cmd.Output()
	code := 0
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatalf("running helper process: %v", err)
	}
	return string(out), code
}

func TestSecondProcessIsRefusedAndLockIsReleased(t *testing.T) {
	target := filepath.Join(t.TempDir(), "state.db")
	l, err := Acquire(target)
	if err != nil {
		t.Fatalf("Acquire: %v", err)
	}

	out, code := runHelper(t, target, false)
	if code != 3 || !strings.Contains(out, "held by another instance") {
		t.Fatalf("a second process must be refused while the lock is held: code=%d out=%q", code, out)
	}
	if !strings.Contains(out, l.Path()) {
		t.Errorf("the refusal must name the lock path %s: %q", l.Path(), out)
	}
	if !strings.Contains(out, fmt.Sprintf("(pid %d)", os.Getpid())) {
		t.Errorf("the refusal should name the holder's pid %d: %q", os.Getpid(), out)
	}

	if err := l.Release(); err != nil {
		t.Fatalf("Release: %v", err)
	}
	if out, code := runHelper(t, target, false); code != 0 || !strings.Contains(out, "ACQUIRED") {
		t.Fatalf("after Release another process must acquire the lock: code=%d out=%q", code, out)
	}
}

// TestLockReleasedWhenHolderExits: a holder that dies without releasing (crash,
// kill -9) leaves no stale lock — the kernel drops it with the process.
func TestLockReleasedWhenHolderExits(t *testing.T) {
	target := filepath.Join(t.TempDir(), "audit.log")
	if out, code := runHelper(t, target, true); code != 0 {
		t.Fatalf("helper must acquire: code=%d out=%q", code, out)
	}
	l, err := Acquire(target)
	if err != nil {
		t.Fatalf("a dead holder's lock must be released by the kernel: %v", err)
	}
	l.Release()
	if _, err := os.Stat(PathFor(target)); err != nil {
		t.Errorf("the sidecar must be left in place (never unlinked): %v", err)
	}
}

func TestSecondAcquireInSameProcessIsRefused(t *testing.T) {
	target := filepath.Join(t.TempDir(), "state.db")
	l, err := Acquire(target)
	if err != nil {
		t.Fatalf("Acquire: %v", err)
	}
	if _, err := Acquire(target); !errors.Is(err, ErrHeld) {
		t.Fatalf("a second Acquire in the same process must fail with ErrHeld, got %v", err)
	}
	if err := l.Release(); err != nil {
		t.Fatal(err)
	}
	if err := l.Release(); err != nil {
		t.Errorf("Release must be idempotent: %v", err)
	}
	l2, err := Acquire(target)
	if err != nil {
		t.Fatalf("Acquire after Release: %v", err)
	}
	l2.Release()
}

// TestOtherSpellingsOfTheSamePathContend: a relative path or a symlinked
// directory must map to the same lock, or a second instance configured with a
// different spelling of the same file would slip through.
func TestOtherSpellingsOfTheSamePathContend(t *testing.T) {
	dir := t.TempDir()
	realDir := filepath.Join(dir, "real")
	if err := os.Mkdir(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(realDir, link); err != nil {
		t.Fatal(err)
	}
	l, err := Acquire(filepath.Join(realDir, "state.db"))
	if err != nil {
		t.Fatalf("Acquire: %v", err)
	}
	defer l.Release()

	if _, err := Acquire(filepath.Join(link, "state.db")); !errors.Is(err, ErrHeld) {
		t.Errorf("a symlinked-directory spelling must hit the same lock, got %v", err)
	}
	t.Chdir(realDir)
	if _, err := Acquire("state.db"); !errors.Is(err, ErrHeld) {
		t.Errorf("a relative spelling must hit the same lock, got %v", err)
	}
}

// TestSidecarIsADotFile: the sidecar must not match the "<log>*" globs log
// shippers use for an audit log and its rotated segments.
func TestSidecarIsADotFile(t *testing.T) {
	target := filepath.Join(t.TempDir(), "audit.log")
	l, err := Acquire(target)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Release()
	want := filepath.Join(filepath.Dir(l.Path()), ".audit.log.lock")
	if l.Path() != want {
		t.Errorf("lock path = %s, want %s", l.Path(), want)
	}
	if ok, _ := filepath.Match("audit.log*", filepath.Base(l.Path())); ok {
		t.Errorf("sidecar %s must not match the audit.log* shipper glob", l.Path())
	}
}

// TestAcquireFailsClosed: an error other than "already held" (here, a lock
// directory that does not exist) refuses rather than proceeding unlocked.
func TestAcquireFailsClosed(t *testing.T) {
	if _, err := Acquire(filepath.Join(t.TempDir(), "missing", "state.db")); err == nil {
		t.Fatal("Acquire must fail when the lock cannot be taken")
	}
}

// TestSymlinkedSidecarIsRefused: a symlink planted at the sidecar path is not
// followed (the lock is never taken on an attacker-chosen file).
func TestSymlinkedSidecarIsRefused(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "state.db")
	victim := filepath.Join(dir, "victim")
	if err := os.WriteFile(victim, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, PathFor(target)); err != nil {
		t.Fatal(err)
	}
	if _, err := Acquire(target); err == nil {
		t.Fatal("a symlinked sidecar must be refused")
	}
	if b, _ := os.ReadFile(victim); string(b) != "keep" {
		t.Errorf("the symlink target must be untouched, got %q", b)
	}
}
