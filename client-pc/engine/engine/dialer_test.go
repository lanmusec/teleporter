package engine

import (
	"context"
	"errors"
	"testing"

	"github.com/lanmusec/teleporter/client-pc/engine/gateway"
	protocol "github.com/lanmusec/teleporter/proto"
)

func TestCountingDialerUDPDisabled(t *testing.T) {
	e := &Engine{udpEnabled: false}
	d := &countingDialer{engine: e}
	_, err := d.OpenUDP(context.Background())
	var pe *gateway.ProxyError
	if !errors.As(err, &pe) || pe.Code != protocol.ProxyError_CODE_UDP_DISABLED {
		t.Fatalf("OpenUDP err = %v, want UDP_DISABLED", err)
	}
}
