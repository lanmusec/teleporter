//go:build !windows

package main

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"
)

func listenPlatform(endpoint string) (net.Listener, string, error) {
	if endpoint == "" {
		return nil, "", fmt.Errorf("helper: endpoint is required")
	}
	if err := os.MkdirAll(filepath.Dir(endpoint), 0o700); err != nil {
		return nil, "", fmt.Errorf("helper: create socket directory: %w", err)
	}
	if _, err := os.Stat(endpoint); err == nil {
		if conn, derr := net.DialTimeout("unix", endpoint, 250*time.Millisecond); derr == nil {
			_ = conn.Close()
			return nil, "", fmt.Errorf("helper: endpoint %s is already in use", endpoint)
		}
		if err := os.Remove(endpoint); err != nil {
			return nil, "", fmt.Errorf("helper: remove stale socket: %w", err)
		}
	}
	ln, err := net.Listen("unix", endpoint)
	if err != nil {
		return nil, "", fmt.Errorf("helper: listen %s: %w", endpoint, err)
	}
	if err := os.Chmod(endpoint, socketMode()); err != nil {
		_ = ln.Close()
		_ = os.Remove(endpoint)
		return nil, "", fmt.Errorf("helper: chmod socket: %w", err)
	}
	return &cleanupListener{Listener: ln, path: endpoint}, endpoint, nil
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
