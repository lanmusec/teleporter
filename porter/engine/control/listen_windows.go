//go:build windows

package control

import (
	"fmt"
	"net"

	"github.com/Microsoft/go-winio"
)

// Listen creates a named pipe owned exclusively by the current user (Windows).
func Listen(endpoint string) (net.Listener, error) {
	if endpoint == "" {
		return nil, fmt.Errorf("control: endpoint is required")
	}
	ln, err := winio.ListenPipe(endpoint, &winio.PipeConfig{
		SecurityDescriptor: "D:P(A;;GA;;;OW)",
	})
	if err != nil {
		return nil, fmt.Errorf("control: listen pipe %s: %w", endpoint, err)
	}
	return ln, nil
}
