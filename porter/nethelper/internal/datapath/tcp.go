package datapath

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"

	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/waiter"

	"github.com/lanmusec/teleporter/porter/nethelper/internal/socks"
)

func (t *Tunnel) handleTCP(req *tcp.ForwarderRequest) {
	id := req.ID()
	if !t.beginFlow() {
		req.Complete(true)
		return
	}
	go func() {
		defer t.endFlow()
		t.serveTCP(req, id)
	}()
}

func (t *Tunnel) serveTCP(req *tcp.ForwarderRequest, id stack.TransportEndpointID) {
	isDNS := isDNSDestination(id.LocalAddress, id.LocalPort)
	select {
	case t.tcpSlots <- struct{}{}:
		defer func() { <-t.tcpSlots }()
	default:
		t.stats.rejected.Add(1)
		req.Complete(true)
		return
	}

	var target socks.Target
	release := func() {}
	if !isDNS {
		var err error
		target, release, err = t.resolveTarget(id.LocalAddress, id.LocalPort)
		if err != nil {
			req.Complete(true)
			return
		}
	}
	defer release()

	var wq waiter.Queue
	ep, tcpErr := req.CreateEndpoint(&wq)
	if tcpErr != nil {
		req.Complete(true)
		t.log.Debug("TUN TCP handshake failed", "err", tcpErr.String(), "dst", id.LocalAddress, "port", id.LocalPort)
		return
	}
	req.Complete(false)
	conn := gonet.NewTCPConn(&wq, ep)
	defer conn.Close()

	stop := context.AfterFunc(t.ctx, func() { _ = conn.Close() })
	defer stop()

	if isDNS {
		t.serveDNSTCP(conn)
		return
	}

	dialCtx, cancel := context.WithTimeout(t.ctx, socksDialTimeout)
	upstream, err := t.currentSocks().DialContext(dialCtx, target)
	cancel()
	if err != nil {
		if !errors.Is(err, context.Canceled) {
			t.stats.socksFailures.Add(1)
			t.log.Debug("SOCKS dial failed", "target", target.Address(), "err", err)
		}
		return
	}
	defer upstream.Close()
	stopUpstream := context.AfterFunc(t.ctx, func() { _ = upstream.Close() })
	defer stopUpstream()

	t.stats.tcpTotal.Add(1)
	t.stats.tcpActive.Add(1)
	defer t.stats.tcpActive.Add(-1)

	bridgeTCP(conn, upstream)
}

// bridgeTCP copies in both directions and preserves TCP half-close. A copy
// error tears down both sides; normal EOF only closes the write side of the
// destination so the peer can still send its remaining response.
func bridgeTCP(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	copyOne := func(dst, src net.Conn) {
		defer wg.Done()
		_, err := io.Copy(dst, src)
		if err != nil {
			_ = a.Close()
			_ = b.Close()
			return
		}
		closeWrite(dst)
	}
	go copyOne(b, a)
	go copyOne(a, b)
	wg.Wait()
}

func closeWrite(conn net.Conn) {
	if cw, ok := conn.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
		return
	}
	_ = conn.Close()
}
