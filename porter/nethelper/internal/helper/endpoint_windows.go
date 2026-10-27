//go:build windows

package helper

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"

	"github.com/Microsoft/go-winio"
)

const pipeNamePrefix = `\\.\pipe\`
const maxPipeNameLength = 256

// validateEndpoint checks a Windows named-pipe endpoint.
func validateEndpoint(endpoint string) error {
	if endpoint == "" {
		return errors.New("endpoint is required")
	}
	if !strings.HasPrefix(strings.ToLower(endpoint), pipeNamePrefix) {
		return fmt.Errorf("endpoint %q is not a named pipe", endpoint)
	}
	if len(endpoint) > maxPipeNameLength {
		return fmt.Errorf("endpoint is too long (%d bytes)", len(endpoint))
	}
	return nil
}

// newConduitEndpoint returns a unique named pipe for one capture session. A
// fixed conduit name would let a stale client or another process collide with
// the next session.
func newConduitEndpoint(base string) (string, error) {
	if err := validateEndpoint(base); err != nil {
		return "", err
	}
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	endpoint := base + "-" + hex.EncodeToString(b[:])
	if err := validateEndpoint(endpoint); err != nil {
		return "", err
	}
	return endpoint, nil
}

// prepareConduitEndpoint is a no-op for named pipes. Listening on a pipe that
// is already owned by another process fails at listen time.
func prepareConduitEndpoint(string) error { return nil }

func listenConduit(endpoint string, _ *uint32, allowedSIDs []string) (net.Listener, error) {
	if err := validateEndpoint(endpoint); err != nil {
		return nil, err
	}
	return winio.ListenPipe(endpoint, &winio.PipeConfig{
		SecurityDescriptor: pipeSecurityDescriptor(allowedSIDs),
	})
}

// validateTokenFilePermissions is a no-op on Windows: the token file is
// protected by an explicit DACL during service installation, and the control
// boundary is the pipe DACL.
func validateTokenFilePermissions(string, os.FileInfo) error { return nil }

// peerAllowed leaves authorization to the pipe DACL on Windows.
func peerAllowed(net.Conn, *uint32) bool { return true }

func removeStaleSocket(string) error { return nil }

func removeSocketIfOwned(string) {}

// ListenControl binds the control named pipe. The pipe DACL is the Windows
// equivalent of the Unix socket owner/permission boundary.
func ListenControl(endpoint string, _ *uint32, allowedSIDs []string) (net.Listener, error) {
	if err := validateEndpoint(endpoint); err != nil {
		return nil, err
	}
	return winio.ListenPipe(endpoint, &winio.PipeConfig{
		SecurityDescriptor: pipeSecurityDescriptor(allowedSIDs),
	})
}

func prepareRuntimeDir(string, *uint32) error { return nil }

func chownSocket(string, *uint32) error { return nil }

// pipeSecurityDescriptor always grants LocalSystem and Administrators; each
// allowed SID is the interactive user permitted to control this helper.
func pipeSecurityDescriptor(allowedSIDs []string) string {
	var b strings.Builder
	b.WriteString("D:P(A;;GA;;;SY)(A;;GA;;;BA)")
	for _, sid := range allowedSIDs {
		sid = strings.TrimSpace(sid)
		if sid == "" {
			continue
		}
		fmt.Fprintf(&b, "(A;;GRGW;;;%s)", sid)
	}
	return b.String()
}
