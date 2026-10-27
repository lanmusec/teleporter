//go:build windows

package localipc

import (
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/Microsoft/go-winio"
)

func dial(endpoint string, timeout time.Duration) (net.Conn, error) {
	if !strings.HasPrefix(strings.ToLower(endpoint), `\\.\pipe\`) {
		return nil, fmt.Errorf("localipc: %q is not a named pipe endpoint", endpoint)
	}
	conn, err := winio.DialPipe(endpoint, &timeout)
	if err != nil {
		return nil, err
	}
	return conn, nil
}
