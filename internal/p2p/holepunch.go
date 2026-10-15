package p2p

import (
	"fmt"
	"log/slog"

	"github.com/libp2p/go-libp2p/p2p/protocol/holepunch"
	"github.com/libp2p/go-libp2p/p2p/protocol/identify"
	ma "github.com/multiformats/go-multiaddr"
)

// slogTracer 把 DCUtR 事件转成日志：开始/成功/失败（含耗时）/尝试/协议错误；
// 可选 hook 供指标导出（在日志之前调用）。
type slogTracer struct {
	log  *slog.Logger
	hook func(*holepunch.Event)
}

var _ holepunch.EventTracer = &slogTracer{}

func (t *slogTracer) Trace(evt *holepunch.Event) {
	if t.hook != nil {
		t.hook(evt)
	}
	remote := evt.Remote.String()
	// libp2p 以指针形式投递事件（Evt: &XXXEvt{...}）
	switch e := evt.Evt.(type) {
	case *holepunch.StartHolePunchEvt:
		t.log.Info("holepunch started", "remote", remote, "their_addrs", e.RemoteAddrs, "rtt", e.RTT.String())
	case *holepunch.EndHolePunchEvt:
		if e.Success {
			t.log.Info("holepunch succeeded (direct upgrade)", "remote", remote, "elapsed", e.EllapsedTime.String())
		} else {
			t.log.Warn("holepunch failed (keeping relay path)", "remote", remote, "elapsed", e.EllapsedTime.String(), "err", e.Error)
		}
	case *holepunch.DirectDialEvt:
		t.log.Debug("holepunch direct dial", "remote", remote, "success", e.Success, "elapsed", e.EllapsedTime.String(), "err", e.Error)
	case *holepunch.HolePunchAttemptEvt:
		t.log.Debug("holepunch attempt", "remote", remote, "attempt", e.Attempt)
	case *holepunch.ProtocolErrorEvt:
		t.log.Warn("holepunch protocol error", "remote", remote, "err", e.Error)
	}
}

// AttachHolePunchService 手工挂载 DCUtR 服务，listenAddrs 为对端可拨的地址集
// （nil 时用当前监听地址）。basic host 内建打洞服务要求存在公网地址才会启动，
// 此入口绕过该门控，供测试、统计与 netns 内网调试使用；
// 生产路径走 Options.EnableHolePunching（公网地址由 identify/中继观测提供）。
func (n *Node) AttachHolePunchService(log *slog.Logger, listenAddrs func() []ma.Multiaddr) (closeFn func(), err error) {
	if listenAddrs == nil {
		listenAddrs = n.Host.Addrs
	}
	ids, err := identify.NewIDService(n.Host)
	if err != nil {
		return nil, fmt.Errorf("identify service: %w", err)
	}
	ids.Start()

	hps, err := holepunch.NewService(n.Host, ids, listenAddrs, holepunch.WithTracer(&slogTracer{log: log}))
	if err != nil {
		ids.Close()
		return nil, fmt.Errorf("holepunch service: %w", err)
	}
	closed := false
	return func() {
		if closed {
			return
		}
		closed = true
		hps.Close()
		ids.Close()
	}, nil
}
