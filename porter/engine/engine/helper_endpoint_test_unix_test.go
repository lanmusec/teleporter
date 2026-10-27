//go:build !windows

package engine

import (
	"net"
	"path/filepath"
	"testing"
)

func helperTestEndpoint(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "helper.sock")
}

func listenHelperEndpoint(t *testing.T, endpoint string) net.Listener {
	t.Helper()
	ln, err := net.Listen("unix", endpoint)
	if err != nil {
		t.Fatal(err)
	}
	return ln
}
