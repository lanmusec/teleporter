//go:build windows

package main

import (
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

// instanceLock guarantees at most one helper touches the journal/state
// directory at a time. It must be acquired before startup recovery so a
// duplicate helper cannot restore (or overwrite) an active system proxy and
// then fail to bind the IPC endpoint.
type instanceLock struct {
	file       *os.File
	overlapped *windows.Overlapped
}

func acquireInstanceLock(stateDir string) (*instanceLock, error) {
	path := filepath.Join(stateDir, "helper.lock")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open instance lock: %w", err)
	}
	ol := new(windows.Overlapped)
	err = windows.LockFileEx(
		windows.Handle(f.Fd()),
		windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY,
		0, 1, 0, ol,
	)
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("helper instance lock %s is held by another process: %w", path, err)
	}
	return &instanceLock{file: f, overlapped: ol}, nil
}

func (l *instanceLock) Close() error {
	if l == nil || l.file == nil {
		return nil
	}
	err := windows.UnlockFileEx(windows.Handle(l.file.Fd()), 0, 1, 0, l.overlapped)
	closeErr := l.file.Close()
	l.file = nil
	if err != nil {
		return err
	}
	return closeErr
}
