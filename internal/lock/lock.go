// Package lock implements a non-blocking single-instance exclusive file lock
// to protect local SQLite and in-memory state from uncoordinated multi-replica runs.
package lock

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// FileLock holds an open locked file descriptor until Release is called.
type FileLock struct {
	path string
	file *os.File
}

// Acquire opens or creates lockPath and acquires a non-blocking exclusive flock.
func Acquire(lockPath string) (*FileLock, error) {
	if lockPath == "" {
		return nil, errors.New("lock path cannot be empty")
	}
	if dir := filepath.Dir(lockPath); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("create lock dir: %w", err)
		}
	}
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open lock file %s: %w", lockPath, err)
	}

	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return nil, fmt.Errorf("another gateway instance already holds lock %s (single-instance deployment required)", lockPath)
		}
		return nil, fmt.Errorf("acquire flock on %s: %w", lockPath, err)
	}

	_ = f.Truncate(0)
	_, _ = f.Seek(0, 0)
	_, _ = fmt.Fprintf(f, "pid=%d\nacquired_at=%s\n", os.Getpid(), time.Now().UTC().Format(time.RFC3339))
	_ = f.Sync()

	return &FileLock{path: lockPath, file: f}, nil
}

// Release releases the file lock and closes the underlying descriptor.
func (l *FileLock) Release() error {
	if l == nil || l.file == nil {
		return nil
	}
	errUnlock := unix.Flock(int(l.file.Fd()), unix.LOCK_UN)
	errClose := l.file.Close()
	l.file = nil
	if errUnlock != nil {
		return errUnlock
	}
	return errClose
}
