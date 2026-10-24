//go:build linux

package platform

import (
	"net"
	"os"
	"strconv"

	"golang.org/x/sys/unix"
)

const (
	linuxStateDir = "/var/lib/tporter/net-helper"
	linuxSocket   = "/run/tporter-nethelper.sock"
)

type Paths struct {
	StateDir string
	Endpoint string
	TokenDir string
}

func DefaultPaths() (Paths, error) {
	return Paths{
		StateDir: linuxStateDir,
		Endpoint: linuxSocket,
		TokenDir: linuxStateDir + "/tokens",
	}, nil
}

func Name() string { return "linux" }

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
		cred, err := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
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

func tunName() string { return "tporter0" }

func isPrivileged() bool { return os.Geteuid() == 0 }
