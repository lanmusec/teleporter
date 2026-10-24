package gateway

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	circuitclient "github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/client"
	ma "github.com/multiformats/go-multiaddr"

	"github.com/lanmusec/teleporter/proto"
	"github.com/lanmusec/teleporter/shared/p2p"
	"github.com/lanmusec/teleporter/shared/regclient"
)

const (
	relayReserveMinRefresh = time.Minute
	// relayReserveMaxRefresh 限制定期刷新间隔：即使连接仍在，也定期重新
	// 预留，覆盖中继服务单独重启等未断开连接的丢预留场景。
	relayReserveMaxRefresh = 5 * time.Minute
	relayConnPollInterval  = 5 * time.Second
)

// runRelayManager 从中继列表选中继并维持预留，回填 relay_addrs 后触发重新注册。
// MVP 策略：取列表第一个中继；预留失效则退避重试（暂不做动态切换）。
func runRelayManager(ctx context.Context, node *p2p.Node, client *regclient.Client, log *slog.Logger, m *relayMetrics) {
	backoff := 2 * time.Second
	var lastRelayAddrs []string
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
		if !slices.Equal(relayAddrs, lastRelayAddrs) {
			client.SetRelayAddrs(relayAddrs)
			client.ForceReRegister()
			lastRelayAddrs = relayAddrs
			log.Info("relay reservation established",
				"relay", ai.ID.String(),
				"expires", res.Expiration.Format(time.RFC3339),
				"relay_addrs", relayAddrs,
			)
		}
		backoff = 2 * time.Second

		refresh := time.Until(res.Expiration) / 2
		if refresh < relayReserveMinRefresh {
			refresh = relayReserveMinRefresh
		} else if refresh > relayReserveMaxRefresh {
			refresh = relayReserveMaxRefresh
		}
		// 中继在预留方最后一条连接断开时立即删除预留；若只按 TTL 中途
		// 休眠，中继重启后网关最长要等半小时才会重新预留，期间客户端
		// 拨号全部得到 NO_RESERVATION。
		lost, ok := waitRelayReservation(ctx, node.Host.Network().Connectedness,
			ai.ID, refresh, relayConnPollInterval)
		if !ok {
			return
		}
		if lost {
			log.Warn("relay connection lost, re-reserving", "relay", ai.ID.String())
		}
	}
}

// waitRelayReservation 等待下一次预留刷新时刻，期间轮询中继连接状态。
// 返回 lost=true 表示连接已断开、应立即重新预留；ok=false 表示 ctx 已取消。
func waitRelayReservation(ctx context.Context, connectedness func(peer.ID) network.Connectedness,
	relay peer.ID, refresh, poll time.Duration) (lost, ok bool) {
	refreshTimer := time.NewTimer(refresh)
	defer refreshTimer.Stop()
	ticker := time.NewTicker(poll)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return false, false
		case <-refreshTimer.C:
			return false, true
		case <-ticker.C:
			if connectedness(relay) != network.Connected {
				return true, true
			}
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
