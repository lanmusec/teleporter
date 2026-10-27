// Package localipc connects to local privileged endpoints. Unix builds use
// Unix domain sockets; Windows builds use named pipes.
package localipc

import (
	"errors"
	"net"
	"time"
)

const defaultTimeout = 5 * time.Second

// Dial connects to a local endpoint. The endpoint is a Unix socket path on Unix
// and a \\.\pipe\... name on Windows.
func Dial(endpoint string, timeout time.Duration) (net.Conn, error) {
	if endpoint == "" {
		return nil, errors.New("localipc: endpoint is required")
	}
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	return dial(endpoint, timeout)
}
