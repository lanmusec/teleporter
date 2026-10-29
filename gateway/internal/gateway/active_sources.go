package gateway

import (
	"context"
	"net/netip"
	"time"
)

const activeSourcesTimeout = 5 * time.Second

// updateActiveSources installs the VIPs whose sessions currently hold a valid
// signed authorization. nftables uses the set as a coarse gate; the session
// manager still checks every packet against the signed grants.
func (g *Gateway) updateActiveSources(addrs []netip.Addr) {
	ctx, cancel := context.WithTimeout(context.Background(), activeSourcesTimeout)
	defer cancel()
	if err := g.dp.SetActiveSources(ctx, addrs); err != nil {
		g.log.Warn("update active sources failed", "err", err)
	}
}
