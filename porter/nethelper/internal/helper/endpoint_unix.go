//go:build !windows

package helper

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// validateEndpoint checks a Unix socket path.
func validateEndpoint(path string) error {
	if path == "" {
		return errors.New("path is required")
	}
	// Linux sun_path is 108 bytes including the NUL; keep a conservative cap
	// that also works on macOS (104).
	if len(path) > 100 {
		return fmt.Errorf("path is too long (%d bytes)", len(path))
	}
	return nil
}

// newConduitEndpoint returns the Unix socket path for one capture session.
func newConduitEndpoint(base string) (string, error) {
	if err := validateEndpoint(base); err != nil {
		return "", err
	}
	return base, nil
}

// prepareConduitEndpoint creates the socket directory and refuses to steal a
// live conduit socket.
func prepareConduitEndpoint(endpoint string) error {
	if err := os.MkdirAll(filepath.Dir(endpoint), 0o700); err != nil {
		return err
	}
	return removeStaleSocket(endpoint)
}

func listenConduit(endpoint string, owner *uint32, _ []string) (net.Listener, error) {
	ln, err := net.Listen("unix", endpoint)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(endpoint, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(endpoint)
		return nil, err
	}
	if err := chownSocket(endpoint, owner); err != nil {
		_ = ln.Close()
		_ = os.Remove(endpoint)
		return nil, err
	}
	return ln, nil
}

// validateTokenFilePermissions rejects token files readable by group/others.
func validateTokenFilePermissions(path string, info os.FileInfo) error {
	if info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("token file %s must not be accessible by group/others (mode %o)", path, info.Mode().Perm())
	}
	return nil
}

func peerAllowed(conn net.Conn, allowed *uint32) bool {
	if allowed == nil {
		return true
	}
	uid, ok := peerUID(conn)
	return ok && uid == *allowed
}

func removeStaleSocket(path string) error {
	if _, err := os.Lstat(path); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if conn, err := net.DialTimeout("unix", path, 250*time.Millisecond); err == nil {
		_ = conn.Close()
		return fmt.Errorf("conduit %s is already in use", path)
	}
	return os.Remove(path)
}

func removeSocketIfOwned(path string) {
	if path == "" {
		return
	}
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&os.ModeSocket == 0 {
		return
	}
	_ = os.Remove(path)
}

// ListenControl creates the token-protected control socket with user-only
// permissions, refusing to steal a live endpoint.
func ListenControl(endpoint string, owner *uint32, _ []string) (net.Listener, error) {
	if err := validateEndpoint(endpoint); err != nil {
		return nil, err
	}
	dir := filepath.Dir(endpoint)
	if err := prepareRuntimeDir(dir, owner); err != nil {
		return nil, err
	}
	if _, err := os.Lstat(endpoint); err == nil {
		if conn, derr := net.DialTimeout("unix", endpoint, 250*time.Millisecond); derr == nil {
			_ = conn.Close()
			return nil, fmt.Errorf("net-helper control endpoint %s is already in use", endpoint)
		}
		if err := os.Remove(endpoint); err != nil {
			return nil, err
		}
	}
	ln, err := net.Listen("unix", endpoint)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(endpoint, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(endpoint)
		return nil, err
	}
	if err := chownSocket(endpoint, owner); err != nil {
		_ = ln.Close()
		_ = os.Remove(endpoint)
		return nil, err
	}
	return &cleanupListener{Listener: ln, path: endpoint}, nil
}

// prepareRuntimeDir creates a directory accessible only by the authorized
// local user. The state/journal directory stays root-only and must be separate.
func prepareRuntimeDir(dir string, owner *uint32) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return err
	}
	if owner != nil {
		if err := os.Chown(dir, int(*owner), -1); err != nil {
			return err
		}
	}
	return nil
}

func chownSocket(path string, owner *uint32) error {
	if owner == nil {
		return nil
	}
	return os.Chown(path, int(*owner), -1)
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
