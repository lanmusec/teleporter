//go:build !windows

package gateway

import (
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

type stateLock struct {
	f *os.File
}

func acquireStateLock(path string) (*stateLock, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open lock: %w", err)
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("gateway is already running (lock %s): %w", path, err)
	}
	return &stateLock{f: f}, nil
}

func (l *stateLock) Close() error {
	if l == nil || l.f == nil {
		return nil
	}
	_ = unix.Flock(int(l.f.Fd()), unix.LOCK_UN)
	return l.f.Close()
}
