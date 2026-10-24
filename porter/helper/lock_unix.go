//go:build !windows

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// instanceLock guarantees at most one helper touches the journal/state
// directory at a time. It must be acquired before startup recovery so a
// duplicate helper cannot restore (or overwrite) an active system proxy and
// then fail to bind the IPC endpoint.
type instanceLock struct {
	file *os.File
}

func acquireInstanceLock(stateDir string) (*instanceLock, error) {
	path := filepath.Join(stateDir, "helper.lock")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open instance lock: %w", err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("helper instance lock %s is held by another process: %w", path, err)
	}
	return &instanceLock{file: f}, nil
}

func (l *instanceLock) Close() error {
	if l == nil || l.file == nil {
		return nil
	}
	err := syscall.Flock(int(l.file.Fd()), syscall.LOCK_UN)
	closeErr := l.file.Close()
	l.file = nil
	if err != nil {
		return err
	}
	return closeErr
}
