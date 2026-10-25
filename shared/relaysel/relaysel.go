// Package relaysel builds relay-only circuit addresses for overlay gateways.
// The client never dials a gateway directly; every candidate is a relay
// multiaddr (with /p2p/<relay-id>) plus the gateway's /p2p-circuit hop.
package relaysel

import (
	"errors"
	"fmt"

	"github.com/libp2p/go-libp2p/core/peer"
	ma "github.com/multiformats/go-multiaddr"
)

// Candidate is one usable relay path to a gateway.
type Candidate struct {
	// Relay is the relay full multiaddr as advertised by the center.
	Relay string
	// RelayInfo is the parsed relay peer/address.
	RelayInfo peer.AddrInfo
	// Circuit is the full /p2p-circuit address of the gateway.
	Circuit string
}

// Build constructs one candidate per advertised relay address. Relay addresses
// must include /p2p/<relay-peer>; duplicates are removed in input order.
func Build(gateway peer.ID, relayAddrs []string) ([]Candidate, error) {
	if gateway == "" {
		return nil, errors.New("relaysel: gateway peer id is required")
	}
	if len(relayAddrs) == 0 {
		return nil, errors.New("relaysel: no relay addresses")
	}
	seen := make(map[string]struct{}, len(relayAddrs))
	out := make([]Candidate, 0, len(relayAddrs))
	for _, raw := range relayAddrs {
		if raw == "" {
			return nil, errors.New("relaysel: empty relay address")
		}
		if _, ok := seen[raw]; ok {
			continue
		}
		relayMA, err := ma.NewMultiaddr(raw)
		if err != nil {
			return nil, fmt.Errorf("relaysel: relay %q: %w", raw, err)
		}
		if _, err := relayMA.ValueForProtocol(ma.P_P2P); err != nil {
			return nil, fmt.Errorf("relaysel: relay %q must include /p2p/<relay-peer>", raw)
		}
		info, err := peer.AddrInfoFromP2pAddr(relayMA)
		if err != nil {
			return nil, fmt.Errorf("relaysel: relay %q: %w", raw, err)
		}
		seen[raw] = struct{}{}
		out = append(out, Candidate{
			Relay:     raw,
			RelayInfo: *info,
			Circuit:   Circuit(raw, gateway),
		})
	}
	return out, nil
}

// Circuit appends the circuit and destination peer hops to a relay address.
func Circuit(relayAddr string, gateway peer.ID) string {
	return relayAddr + "/p2p-circuit/p2p/" + gateway.String()
}
