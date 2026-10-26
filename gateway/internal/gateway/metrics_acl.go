package gateway

import (
	"context"
	"time"

	"github.com/lanmusec/teleporter/gateway/internal/datapath"
)

const (
	accessGrantACLMetricsInterval = 10 * time.Second
	accessGrantACLMetricsTimeout  = 5 * time.Second
)

// aclMetricsLoop exports nftables counters for access-grant ACL rules. Only access-grant
// /32 rules are sampled; general overlay ACL traffic stays in nft only. The
// nft counter resets on every dynamic chain rebuild, which metrics converts to
// cumulative deltas.
func (g *Gateway) aclMetricsLoop(ctx context.Context) {
	reader, ok := g.dp.(datapath.AccessGrantACLCounterReader)
	if !ok {
		return
	}
	ticker := time.NewTicker(accessGrantACLMetricsInterval)
	defer ticker.Stop()
	failing := false
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			readCtx, cancel := context.WithTimeout(ctx, accessGrantACLMetricsTimeout)
			hits, err := reader.AccessGrantACLCounters(readCtx)
			cancel()
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				g.metrics.accessGrantACLReadErrors.Inc()
				if !failing {
					failing = true
					g.log.Warn("read access-grant acl counters failed", "err", err)
				}
				continue
			}
			if failing {
				failing = false
				g.log.Info("access-grant acl counters recovered")
			}
			g.metrics.observeAccessGrantACLHits(hits)
		}
	}
}
