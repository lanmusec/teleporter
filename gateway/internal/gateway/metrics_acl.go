package gateway

import (
	"context"
	"time"

	"github.com/lanmusec/teleporter/gateway/internal/datapath"
)

const (
	targetACLMetricsInterval = 10 * time.Second
	targetACLMetricsTimeout  = 5 * time.Second
)

// aclMetricsLoop exports nftables counters for target ACL rules. Only target
// /32 rules are sampled; general overlay ACL traffic stays in nft only. The
// nft counter resets on every dynamic chain rebuild, which metrics converts to
// cumulative deltas.
func (g *Gateway) aclMetricsLoop(ctx context.Context) {
	reader, ok := g.dp.(datapath.TargetACLCounterReader)
	if !ok {
		return
	}
	ticker := time.NewTicker(targetACLMetricsInterval)
	defer ticker.Stop()
	failing := false
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			readCtx, cancel := context.WithTimeout(ctx, targetACLMetricsTimeout)
			hits, err := reader.TargetACLCounters(readCtx)
			cancel()
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				g.metrics.targetACLReadErrors.Inc()
				if !failing {
					failing = true
					g.log.Warn("read target acl counters failed", "err", err)
				}
				continue
			}
			if failing {
				failing = false
				g.log.Info("target acl counters recovered")
			}
			g.metrics.observeTargetACLHits(hits)
		}
	}
}
