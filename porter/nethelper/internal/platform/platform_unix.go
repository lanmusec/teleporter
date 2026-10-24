//go:build !windows

package platform

import (
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

// Listen creates the local IPC endpoint. The endpoint is only a transport
// boundary: every request is authenticated with a per-user token and peer UID.
func Listen(endpoint string) (net.Listener, string, error) {
	if endpoint == "" {
		return nil, "", fmt.Errorf("net-helper: endpoint is required")
	}
	if err := os.MkdirAll(filepath.Dir(endpoint), 0o755); err != nil {
		return nil, "", fmt.Errorf("net-helper: create socket directory: %w", err)
	}
	if _, err := os.Stat(endpoint); err == nil {
		if conn, derr := net.DialTimeout("unix", endpoint, 250*time.Millisecond); derr == nil {
			_ = conn.Close()
			return nil, "", fmt.Errorf("net-helper: endpoint %s is already in use", endpoint)
		}
		if err := os.Remove(endpoint); err != nil {
			return nil, "", fmt.Errorf("net-helper: remove stale socket: %w", err)
		}
	}
	ln, err := net.Listen("unix", endpoint)
	if err != nil {
		return nil, "", fmt.Errorf("net-helper: listen %s: %w", endpoint, err)
	}
	if err := os.Chmod(endpoint, 0o666); err != nil {
		_ = ln.Close()
		_ = os.Remove(endpoint)
		return nil, "", fmt.Errorf("net-helper: chmod socket: %w", err)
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

// instanceLock guarantees at most one helper touches the journal and network
// state at a time. It is acquired before startup recovery.
type instanceLock struct {
	file *os.File
}

// AcquireInstanceLock takes an exclusive lock in the root-only state directory.
func AcquireInstanceLock(stateDir string) (io.Closer, error) {
	path := filepath.Join(stateDir, "net-helper.lock")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open instance lock: %w", err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("net-helper instance lock %s is held by another process: %w", path, err)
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

// OpenLogWriter returns nil on Unix; launchd and systemd capture stderr.
func OpenLogWriter(string) (io.WriteCloser, error) { return nil, nil }

// waitForUnixEndpoint waits for the daemon to accept connections. Checking for
// the socket file alone would accept a stale socket left by SIGKILL.
func waitForUnixEndpoint(path string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if conn, err := net.DialTimeout("unix", path, 250*time.Millisecond); err == nil {
			_ = conn.Close()
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return fmt.Errorf("net-helper endpoint did not become ready at %s", path)
}
