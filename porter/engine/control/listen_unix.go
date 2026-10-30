//go:build !windows

package control

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Listen creates a Unix domain socket: directory 0700, socket 0600. A stale
// socket is probed first and only then removed, so a live engine is not
// deleted.
func Listen(endpoint string) (net.Listener, error) {
	if endpoint == "" {
		return nil, fmt.Errorf("control: endpoint is required")
	}
	dir := filepath.Dir(endpoint)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("control: create socket directory: %w", err)
	}
	_ = os.Chmod(dir, 0o700)
	if _, err := os.Stat(endpoint); err == nil {
		if conn, derr := net.DialTimeout("unix", endpoint, 250*time.Millisecond); derr == nil {
			_ = conn.Close()
			return nil, fmt.Errorf("control: endpoint %s is already in use", endpoint)
		}
		if err := os.Remove(endpoint); err != nil {
			return nil, fmt.Errorf("control: remove stale socket: %w", err)
		}
	}
	ln, err := net.Listen("unix", endpoint)
	if err != nil {
		return nil, fmt.Errorf("control: listen %s: %w", endpoint, err)
	}
	if err := os.Chmod(endpoint, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(endpoint)
		return nil, fmt.Errorf("control: chmod socket: %w", err)
	}
	return &cleanupListener{Listener: ln, path: endpoint}, nil
}

type cleanupListener struct {
	net.Listener
	path string
	once sync.Once
}

func (l *cleanupListener) Close() error {
	err := l.Listener.Close()
	l.once.Do(func() { _ = os.Remove(l.path) })
	return err
}
