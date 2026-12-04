// Package instancelock enforces the single-instance posture of the stateful
// services (docs/HA.md, "Singleton assumptions"). A service takes an exclusive,
// non-blocking advisory lock (flock LOCK_EX|LOCK_NB) on a sidecar next to each
// file it owns (the state database, the audit log). A second process pointed at
// the same file then fails fast instead of silently splitting freezes, grants,
// approvals and the audit hash chain with the first.
//
// The sidecar for <dir>/<name> is <dir>/.<name>.lock — a dot-file, so it never
// matches the "<log>*" globs that log shippers use to follow an audit log and
// its rotated segments, nor the audit segment discovery.
//
// Semantics:
//
//   - The lock is per open file description, so it is exclusive within one
//     process as well: a second Acquire of the same file in the same process is
//     refused until the first is released. Code that simulates a restart (tests)
//     must release the old handle first, which is what a real restart does.
//   - It is fail-closed: any locking error, not only "already held", is
//     returned and the caller refuses to start.
//   - The kernel releases it when the process exits or crashes, so there is no
//     stale-lock cleanup. The sidecar is never deleted (deleting and re-creating
//     it would let two processes lock two different inodes); a leftover file is
//     harmless.
//   - It is advisory and local: it catches two processes on one host (or on a
//     filesystem whose flock is coherent across the processes that share it).
//     It does not catch separate hosts with separate files, and flock on
//     network filesystems is not reliable.
package instancelock

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
)

// PathFor returns the lock sidecar for the guarded file at path (as given; no
// canonicalisation): <dir>/.<name>.lock.
func PathFor(path string) string {
	return filepath.Join(filepath.Dir(path), "."+filepath.Base(path)+".lock")
}

// ErrHeld reports that another holder owns the lock: a second instance is
// already running against the same file.
var ErrHeld = errors.New("held by another instance")

// Lock is a held instance lock. Release it with Release; process exit releases
// it too.
type Lock struct {
	path string
	f    *os.File
	once sync.Once
	err  error
}

// Path returns the lock file's path.
func (l *Lock) Path() string { return l.path }

// Acquire takes the exclusive instance lock for target (the guarded file's
// path; it need not exist yet). The sidecar is derived from target's canonical
// path — absolute, with symlinks resolved — so two spellings of the same file
// (a relative path, a symlinked directory) contend for the same lock.
func Acquire(target string) (*Lock, error) {
	canon, err := canonical(target)
	if err != nil {
		return nil, fmt.Errorf("instance lock for %s: %w", target, err)
	}
	path := PathFor(canon)
	f, err := openLockFile(path)
	if err != nil {
		return nil, fmt.Errorf("instance lock %s: %w", path, err)
	}
	if err := lockExclusive(f); err != nil {
		holder := readHolder(f)
		f.Close()
		if errors.Is(err, ErrHeld) {
			return nil, fmt.Errorf("instance lock %s is %w%s: another process is already running against %s; "+
				"infrabroker services are single-instance (docs/HA.md) — stop the other process or point this one at its own files",
				path, ErrHeld, holder, canon)
		}
		return nil, fmt.Errorf("instance lock %s: %w", path, err)
	}
	// Record the holder's PID for the refusal message of the next contender.
	// Informational only (the flock is the lock), so a failure here is ignored.
	if err := f.Truncate(0); err == nil {
		_, _ = f.WriteAt([]byte(strconv.Itoa(os.Getpid())+"\n"), 0)
	}
	return &Lock{path: path, f: f}, nil
}

// Release drops the lock. It is idempotent; a nil Lock is a no-op.
func (l *Lock) Release() error {
	if l == nil {
		return nil
	}
	l.once.Do(func() {
		uerr := unlock(l.f)
		cerr := l.f.Close()
		l.err = errors.Join(uerr, cerr)
	})
	return l.err
}

// canonical returns target as an absolute path with symlinks resolved: the
// whole path when target exists, otherwise its parent directory (which must
// exist — the service is about to create the file in it).
func canonical(target string) (string, error) {
	abs, err := filepath.Abs(target)
	if err != nil {
		return "", err
	}
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		return resolved, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	dir, err := filepath.EvalSymlinks(filepath.Dir(abs))
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, filepath.Base(abs)), nil
}

// readHolder returns " (pid N)" from the lock file's recorded holder, or "".
func readHolder(f *os.File) string {
	buf := make([]byte, 32)
	n, _ := f.ReadAt(buf, 0)
	pid := strings.TrimSpace(string(buf[:n]))
	if _, err := strconv.Atoi(pid); err != nil {
		return ""
	}
	return " (pid " + pid + ")"
}
