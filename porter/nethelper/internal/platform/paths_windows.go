//go:build windows

package platform

import (
	"net"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

const windowsPipeEndpoint = `\\.\pipe\tporter-net-helper`

// Paths describes the service's fixed filesystem locations.
type Paths struct {
	StateDir string
	Endpoint string
	TokenDir string
}

// windowsInstallBase is fixed under ProgramData so every elevated user maps to
// the same service, token directory, and journal.
func windowsInstallBase() string {
	base := os.Getenv("ProgramData")
	if base == "" {
		base = `C:\ProgramData`
	}
	return filepath.Join(base, "tporter", "net-helper")
}

func DefaultPaths() (Paths, error) {
	stateDir := filepath.Join(windowsInstallBase(), "state")
	return Paths{
		StateDir: stateDir,
		Endpoint: windowsPipeEndpoint,
		TokenDir: filepath.Join(stateDir, "tokens"),
	}, nil
}

// Name is the platform identifier reported in hello/status.
func Name() string { return "windows" }

// PeerID returns the SID of the connected local process. The token directory
// is keyed by this identity, so one user's app cannot authorize another user's
// session even though the pipe DACL admits all authenticated users.
func PeerID(conn net.Conn) (string, bool) {
	fd, ok := conn.(interface{ Fd() uintptr })
	if !ok {
		return "", false
	}
	var pid uint32
	if err := windows.GetNamedPipeClientProcessId(windows.Handle(fd.Fd()), &pid); err != nil || pid == 0 {
		return "", false
	}
	process, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "", false
	}
	defer windows.CloseHandle(process)
	var token windows.Token
	if err := windows.OpenProcessToken(process, windows.TOKEN_QUERY, &token); err != nil {
		return "", false
	}
	defer token.Close()
	user, err := token.GetTokenUser()
	if err != nil || user.User.Sid == nil {
		return "", false
	}
	return user.User.Sid.String(), true
}

func tunName() string { return "tporter" }

func isPrivileged() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}
