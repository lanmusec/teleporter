package p2p

import (
	"fmt"
	"log/slog"

	"github.com/libp2p/go-libp2p/p2p/protocol/holepunch"
	"github.com/libp2p/go-libp2p/p2p/protocol/identify"
	ma "github.com/multiformats/go-multiaddr"
)

// slogTracer turns DCUtR events into logs: start/success/failure (with
// elapsed time)/attempt/protocol error; the optional hook is for metrics export
// (called before logging).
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
	// libp2p delivers events as pointers (Evt: &XXXEvt{...})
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

// AttachHolePunchService manually attaches a DCUtR service; listenAddrs is the
// set of addresses peers can dial (nil means the current listen addresses). The
// hole-punching service built into basic host only starts when a public address
// exists; this entry point bypasses that gate for tests, statistics, and netns
// debugging. The production path uses Options.EnableHolePunching (public
// addresses come from identify/relay observation).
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
