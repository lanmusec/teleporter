package p2p

import (
	"github.com/libp2p/go-libp2p/core/network"
	ma "github.com/multiformats/go-multiaddr"
)

// IsRelayed reports whether a connection is carried over a /p2p-circuit
// relay. The overlay v1 data plane is relay-only.
func IsRelayed(conn network.Conn) bool {
	if conn == nil {
		return false
	}
	_, err := conn.RemoteMultiaddr().ValueForProtocol(ma.P_CIRCUIT)
	return err == nil
}
