//go:build windows

package engine

import (
	"fmt"
	"net"
	"os"
	"testing"
	"time"

	"github.com/Microsoft/go-winio"
)

func helperTestEndpoint(t *testing.T) string {
	t.Helper()
	return fmt.Sprintf(`\\.\pipe\tporter-engine-test-%d-%d`, os.Getpid(), time.Now().UnixNano())
}

func listenHelperEndpoint(t *testing.T, endpoint string) net.Listener {
	t.Helper()
	ln, err := winio.ListenPipe(endpoint, nil)
	if err != nil {
		t.Fatal(err)
	}
	return ln
}
