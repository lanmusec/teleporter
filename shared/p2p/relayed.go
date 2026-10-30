package p2p

import (
	"github.com/libp2p/go-libp2p/core/network"
	ma "github.com/multiformats/go-multiaddr"
)

// Path classifies how an overlay data stream reaches its peer.
type Path int

const (
	PathUnknown Path = iota
	PathRelay
	PathDirect
)

// ConnPath reports whether a connection is relayed via /p2p-circuit or direct.
func ConnPath(conn network.Conn) Path {
	if conn == nil || conn.RemoteMultiaddr() == nil {
		return PathUnknown
	}
	if _, err := conn.RemoteMultiaddr().ValueForProtocol(ma.P_CIRCUIT); err == nil {
		return PathRelay
	}
	return PathDirect
}

// IsRelayed reports whether a connection is carried over a /p2p-circuit relay.
func IsRelayed(conn network.Conn) bool { return ConnPath(conn) == PathRelay }
