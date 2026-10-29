package overlayapi

import (
	"fmt"
	"net/netip"
	"slices"
	"sort"

	"github.com/libp2p/go-libp2p/core/peer"

	protocol "github.com/lanmusec/teleporter/proto"
)

const (
	siteModeReal    = "real"
	siteModeVirtual = "virtual"
)

// sitePrefixMode is one gateway real prefix together with its derived access
// mode. Modes and conflict groups are never persisted as truth: they are
// recomputed from the current site table so a stale snapshot cannot widen
// routing or access grants.
type sitePrefixMode struct {
	peer          peer.ID
	real          netip.Prefix
	virtual       netip.Prefix
	mode          string
	conflictGroup string
}

type sitePrefixKey struct {
	peer peer.ID
	real netip.Prefix
}

// computeSitePrefixModes groups prefixes of different gateways by overlap.
// Every prefix in a group with more than one member is conservative `virtual`;
// a prefix that only overlaps another prefix of the same gateway is left
// alone because RegisterGateway rejects that configuration.
func computeSitePrefixModes(entries []sitePrefixMode) []sitePrefixMode {
	out := slices.Clone(entries)
	sort.Slice(out, func(i, j int) bool {
		if out[i].peer != out[j].peer {
			return out[i].peer.String() < out[j].peer.String()
		}
		if cmp := out[i].real.Addr().Compare(out[j].real.Addr()); cmp != 0 {
			return cmp < 0
		}
		return out[i].real.Bits() < out[j].real.Bits()
	})
	for i := range out {
		out[i].mode = siteModeReal
		out[i].conflictGroup = ""
	}

	parent := make([]int, len(out))
	size := make([]int, len(out))
	for i := range parent {
		parent[i] = i
		size[i] = 1
	}
	var find func(int) int
	find = func(i int) int {
		for parent[i] != i {
			parent[i] = parent[parent[i]]
			i = parent[i]
		}
		return i
	}
	union := func(a, b int) {
		ra, rb := find(a), find(b)
		if ra == rb {
			return
		}
		if size[ra] < size[rb] {
			ra, rb = rb, ra
		}
		parent[rb] = ra
		size[ra] += size[rb]
	}
	for i := range out {
		for j := i + 1; j < len(out); j++ {
			if out[i].peer == out[j].peer {
				continue
			}
			if out[i].real.Overlaps(out[j].real) {
				union(i, j)
			}
		}
	}

	groupIDs := make(map[int]string)
	nextGroup := 0
	for i := range out {
		root := find(i)
		if size[root] <= 1 {
			continue
		}
		group, ok := groupIDs[root]
		if !ok {
			nextGroup++
			group = fmt.Sprintf("conflict-%d", nextGroup)
			groupIDs[root] = group
		}
		out[i].mode = siteModeVirtual
		out[i].conflictGroup = group
	}
	return out
}

// networkGatewaysLocked returns a network's gateways ordered by PeerID. Callers
// must hold c.mu.
func (c *Controller) networkGatewaysLocked(networkUID uint64) []*gateway {
	byPeer := c.gateways[networkUID]
	out := make([]*gateway, 0, len(byPeer))
	for _, gw := range byPeer {
		out = append(out, gw)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].peerID.String() < out[j].peerID.String()
	})
	return out
}

// gatewayLocked returns the site registered by peerID, if any.
func (c *Controller) gatewayLocked(networkUID uint64, peerID peer.ID) *gateway {
	return c.gateways[networkUID][peerID]
}

// sitePrefixModesLocked derives access modes for every real prefix in a
// network. Callers must hold c.mu.
func (c *Controller) sitePrefixModesLocked(networkUID uint64) []sitePrefixMode {
	var entries []sitePrefixMode
	for _, gw := range c.networkGatewaysLocked(networkUID) {
		for _, real := range sortedReals(gw.prefixes) {
			entries = append(entries, sitePrefixMode{
				peer:    gw.peerID,
				real:    real,
				virtual: gw.prefixes[real],
			})
		}
	}
	return computeSitePrefixModes(entries)
}

func sitePrefixModeIndex(modes []sitePrefixMode) map[sitePrefixKey]sitePrefixMode {
	out := make(map[sitePrefixKey]sitePrefixMode, len(modes))
	for _, mode := range modes {
		out[sitePrefixKey{peer: mode.peer, real: mode.real}] = mode
	}
	return out
}

// sitesLocked builds the site table sent to gateways and used by diagnostics.
// The caller's site is included; gateways filter themselves when creating
// outbound site streams.
func (c *Controller) sitesLocked(networkUID uint64) []*protocol.OverlaySite {
	modes := c.sitePrefixModesLocked(networkUID)
	byPeer := make(map[peer.ID][]sitePrefixMode)
	for _, mode := range modes {
		byPeer[mode.peer] = append(byPeer[mode.peer], mode)
	}
	sites := make([]*protocol.OverlaySite, 0, len(byPeer))
	for _, gw := range c.networkGatewaysLocked(networkUID) {
		site := &protocol.OverlaySite{
			PeerId:       []byte(gw.peerID),
			Region:       gw.region,
			RelayAddrs:   slices.Clone(gw.relayAddrs),
			LastSeenUnix: unixOrZero(gw.lastSeen),
			Capabilities: slices.Clone(gw.capabilities),
		}
		for _, mode := range byPeer[gw.peerID] {
			site.Prefixes = append(site.Prefixes, &protocol.OverlaySitePrefix{
				RealPrefix:    mode.real.String(),
				VirtualPrefix: mode.virtual.String(),
				Mode:          mode.mode,
				ConflictGroup: mode.conflictGroup,
			})
		}
		sites = append(sites, site)
	}
	return sites
}

// gatewaysCoveringLocked returns gateways whose registered real prefixes
// contain addr. Within one gateway prefixes cannot overlap, so a gateway
// appears at most once.
func (c *Controller) gatewaysCoveringLocked(networkUID uint64, addr netip.Addr) []*gateway {
	var out []*gateway
	for _, gw := range c.networkGatewaysLocked(networkUID) {
		if _, _, ok := gatewayPrefixForAddr(gw, addr); ok {
			out = append(out, gw)
		}
	}
	return out
}

func gatewayPrefixForAddr(gw *gateway, addr netip.Addr) (netip.Prefix, netip.Prefix, bool) {
	if gw == nil {
		return netip.Prefix{}, netip.Prefix{}, false
	}
	for _, real := range sortedReals(gw.prefixes) {
		if real.Contains(addr) {
			return real, gw.prefixes[real], true
		}
	}
	return netip.Prefix{}, netip.Prefix{}, false
}
