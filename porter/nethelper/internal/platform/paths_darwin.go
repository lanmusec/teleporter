//go:build darwin

package platform

import (
	"net"
	"os"
	"path/filepath"
	"strconv"

	"golang.org/x/sys/unix"
)

const (
	darwinStateDir  = "/var/db/io.lanmusec.teleporter.nethelper"
	darwinSocket    = "/var/run/io.lanmusec.teleporter.nethelper.sock"
	darwinTokenName = "tokens"
)

// Paths describes the daemon's fixed filesystem locations.
type Paths struct {
	StateDir string
	Endpoint string
	TokenDir string
}

func DefaultPaths() (Paths, error) {
	return Paths{
		StateDir: darwinStateDir,
		Endpoint: darwinSocket,
		TokenDir: filepath.Join(darwinStateDir, darwinTokenName),
	}, nil
}

// Name is the platform identifier reported in hello/status.
func Name() string { return "macos" }

// PeerID returns the effective UID of the connected local process. The token
// directory is keyed by this identity, so one user's app cannot authorize
// another user's session.
func PeerID(conn net.Conn) (string, bool) {
	unixConn, ok := conn.(*net.UnixConn)
	if !ok {
		return "", false
	}
	raw, err := unixConn.SyscallConn()
	if err != nil {
		return "", false
	}
	var uid uint32
	var credErr error
	if err := raw.Control(func(fd uintptr) {
		cred, err := unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
		if err != nil {
			credErr = err
			return
		}
		uid = cred.Uid
	}); err != nil || credErr != nil {
		return "", false
	}
	return strconv.FormatUint(uint64(uid), 10), true
}

// tunName is passed to the kernel; macOS assigns the actual utunN suffix.
func tunName() string { return "utun" }

func isPrivileged() bool { return os.Geteuid() == 0 }
