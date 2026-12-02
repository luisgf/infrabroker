//go:build linux || darwin || freebsd || netbsd || openbsd || dragonfly

package instancelock

import (
	"errors"
	"os"
	"syscall"
)

// openLockFile opens (or creates) the sidecar, refusing to follow a symlink
// planted at its path.
func openLockFile(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
}

// lockExclusive takes flock(LOCK_EX|LOCK_NB), retrying EINTR. A lock held
// elsewhere is reported as ErrHeld; any other error is returned as is (the
// caller refuses to start either way).
func lockExclusive(f *os.File) error {
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		switch {
		case err == nil:
			return nil
		case errors.Is(err, syscall.EINTR):
			continue
		case errors.Is(err, syscall.EWOULDBLOCK):
			return ErrHeld
		default:
			return err
		}
	}
}

func unlock(f *os.File) error {
	return syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
}
