//go:build !windows

package localipc

import (
	"net"
	"time"
)

func dial(endpoint string, timeout time.Duration) (net.Conn, error) {
	return net.DialTimeout("unix", endpoint, timeout)
}
