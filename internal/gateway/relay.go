package gateway

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	circuitclient "github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/client"
	ma "github.com/multiformats/go-multiaddr"

	"github.com/lanmusec/teleporter/internal/p2p"
	"github.com/lanmusec/teleporter/internal/protocol"
	"github.com/lanmusec/teleporter/internal/regclient"
)

const relayReserveMinRefresh = time.Minute

// runRelayManager 从中继列表选中继并维持预留，回填 relay_addrs 后触发重新注册。
// MVP 策略：取列表第一个中继；预留失效则退避重试（暂不做动态切换）。
func runRelayManager(ctx context.Context, node *p2p.Node, client *regclient.Client, log *slog.Logger, m *relayMetrics) {
	backoff := 2 * time.Second
	for ctx.Err() == nil {
		relayInfo, err := pickRelay(ctx, client)
		if err != nil {
			log.Warn("no relay available", "err", err, "retry_in", backoff.String())
			if !sleepCtx(ctx, backoff) {
				return
			}
			backoff = min(backoff*2, 30*time.Second)
			continue
		}

		ai, err := relayAddrInfo(relayInfo)
		if err != nil {
			log.Warn("invalid relay record", "relay", peer.ID(relayInfo.PeerId).String(), "err", err, "retry_in", backoff.String())
			if !sleepCtx(ctx, backoff) {
				return
			}
			backoff = min(backoff*2, 30*time.Second)
			continue
		}

		res, err := circuitclient.Reserve(ctx, node.Host, ai)
		if err != nil {
			if m != nil {
				m.failed.Inc()
			}
			log.Warn("relay reservation failed", "relay", ai.ID.String(), "err", err, "retry_in", backoff.String())
			if !sleepCtx(ctx, backoff) {
				return
			}
			backoff = min(backoff*2, 30*time.Second)
			continue
		}
		if m != nil {
			m.ok.Inc()
		}

		relayAddrs := circuitAddrs(node.Host.ID(), ai)
		client.SetRelayAddrs(relayAddrs)
		client.ForceReRegister()
		log.Info("relay reservation established",
			"relay", ai.ID.String(),
			"expires", res.Expiration.Format(time.RFC3339),
			"relay_addrs", relayAddrs,
		)
		backoff = 2 * time.Second

		refresh := time.Until(res.Expiration) / 2
		if refresh < relayReserveMinRefresh {
			refresh = relayReserveMinRefresh
		}
		if !sleepCtx(ctx, refresh) {
			return
		}
	}
}

func pickRelay(ctx context.Context, client *regclient.Client) (*protocol.Relay, error) {
	relays, err := client.ListRelays(ctx)
	if err != nil {
		return nil, err
	}
	if len(relays) == 0 {
		return nil, errors.New("no relays registered")
	}
	return relays[0], nil
}

func relayAddrInfo(r *protocol.Relay) (peer.AddrInfo, error) {
	ai := peer.AddrInfo{ID: peer.ID(r.PeerId)}
	for _, s := range r.Addrs {
		a, err := ma.NewMultiaddr(s)
		if err != nil {
			return peer.AddrInfo{}, fmt.Errorf("relay addr %q: %w", s, err)
		}
		ai.Addrs = append(ai.Addrs, a)
	}
	if len(ai.Addrs) == 0 {
		return peer.AddrInfo{}, errors.New("relay has no addrs")
	}
	return ai, nil
}

// circuitAddrs 构造本节点经该中继的可达地址：
// <relay地址>/p2p/<relayID>/p2p-circuit/p2p/<selfID>。
func circuitAddrs(self peer.ID, relay peer.AddrInfo) []string {
	out := make([]string, 0, len(relay.Addrs))
	for _, a := range relay.Addrs {
		full := a.Encapsulate(ma.StringCast(fmt.Sprintf("/p2p/%s/p2p-circuit/p2p/%s", relay.ID, self)))
		out = append(out, full.String())
	}
	return out
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
