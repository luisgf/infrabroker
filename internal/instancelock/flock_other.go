//go:build !(linux || darwin || freebsd || netbsd || openbsd || dragonfly)

package instancelock

import (
	"errors"
	"os"
	"runtime"
)

// Fail-closed on platforms without flock: refusing to start is safer than
// running without the single-instance guard.
var errUnsupported = errors.New("single-instance locking is not supported on " + runtime.GOOS)

func openLockFile(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
}

func lockExclusive(*os.File) error { return errUnsupported }

func unlock(*os.File) error { return nil }
