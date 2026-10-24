//go:build windows

package platform

import (
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

// The pipe admits authenticated users but authentication still requires the
// per-user token stored under the SYSTEM-only state directory and the caller
// SID read from the pipe peer. Administrator access is reserved for install and
// uninstall.
const windowsPipeSDDL = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)"

// Listen creates the fixed named pipe used by the desktop client.
func Listen(endpoint string) (net.Listener, string, error) {
	if endpoint == "" {
		return nil, "", fmt.Errorf("net-helper: endpoint is required")
	}
	if !strings.HasPrefix(strings.ToLower(endpoint), `\\.\pipe\`) {
		return nil, "", fmt.Errorf("net-helper: invalid named pipe endpoint %q", endpoint)
	}
	ln, err := winio.ListenPipe(endpoint, &winio.PipeConfig{
		SecurityDescriptor: windowsPipeSDDL,
		InputBufferSize:    64 * 1024,
		OutputBufferSize:   64 * 1024,
	})
	if err != nil {
		return nil, "", fmt.Errorf("net-helper: listen %s: %w", endpoint, err)
	}
	return ln, endpoint, nil
}

// instanceLock guarantees at most one helper touches the journal and network
// state at a time. It is acquired before startup recovery.
type instanceLock struct {
	file       *os.File
	overlapped *windows.Overlapped
}

func AcquireInstanceLock(stateDir string) (io.Closer, error) {
	path := filepath.Join(stateDir, "net-helper.lock")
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
		return nil, fmt.Errorf("net-helper instance lock %s is held by another process: %w", path, err)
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

const maxLogSize = 4 << 20

// OpenLogWriter sends service logs to a size-capped file: the SCM has no
// stderr capture for a LocalSystem service.
func OpenLogWriter(stateDir string) (io.WriteCloser, error) {
	path := filepath.Join(stateDir, "net-helper.log")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open net-helper log: %w", err)
	}
	log := &rotatingLog{path: path, file: f}
	if info, err := f.Stat(); err == nil {
		log.size = info.Size()
	}
	return log, nil
}

type rotatingLog struct {
	mu   sync.Mutex
	path string
	file *os.File
	size int64
}

func (l *rotatingLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file == nil {
		return 0, os.ErrClosed
	}
	if l.size+int64(len(p)) > maxLogSize {
		_ = l.file.Close()
		_ = os.Remove(l.path + ".1")
		_ = os.Rename(l.path, l.path+".1")
		f, err := os.OpenFile(l.path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
		if err != nil {
			l.file = nil
			return 0, err
		}
		l.file = f
		l.size = 0
	}
	n, err := l.file.Write(p)
	l.size += int64(n)
	return n, err
}

func (l *rotatingLog) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file == nil {
		return nil
	}
	err := l.file.Close()
	l.file = nil
	return err
}

// waitForPipe waits until the service actually accepts a connection. A named
// pipe exists only while the listener is alive, so a dial is the readiness
// signal.
func waitForPipe(endpoint string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return fmt.Errorf("net-helper pipe did not become ready at %s", endpoint)
		}
		wait := 250 * time.Millisecond
		if remaining < wait {
			wait = remaining
		}
		conn, err := winio.DialPipe(endpoint, &wait)
		if err == nil {
			_ = conn.Close()
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
}
