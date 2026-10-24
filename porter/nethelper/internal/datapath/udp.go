package datapath

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"

	"github.com/lanmusec/teleporter/porter/nethelper/internal/socks"
)

func (t *Tunnel) handleUDP(req *udp.ForwarderRequest) bool {
	id := req.ID()
	isDNS := isDNSDestination(id.LocalAddress, id.LocalPort)
	t.mu.RLock()
	udpEnabled := t.udpEnabled
	t.mu.RUnlock()
	if !isDNS && !udpEnabled {
		t.stats.rejected.Add(1)
		return false
	}
	select {
	case t.udpSlots <- struct{}{}:
	default:
		t.stats.rejected.Add(1)
		return false
	}

	var target socks.Target
	release := func() {}
	if !isDNS {
		var err error
		target, release, err = t.resolveTarget(id.LocalAddress, id.LocalPort)
		if err != nil {
			<-t.udpSlots
			return false
		}
	}
	if !t.beginFlow() {
		<-t.udpSlots
		release()
		return false
	}
	go func() {
		defer t.endFlow()
		defer release()
		defer func() { <-t.udpSlots }()
		if isDNS {
			t.serveDNSUDP(req)
			return
		}
		t.serveUDP(req, target)
	}()
	return true
}

func (t *Tunnel) serveUDP(req *udp.ForwarderRequest, target socks.Target) {
	var wq waiter.Queue
	ep, udpErr := req.CreateEndpoint(&wq)
	if udpErr != nil {
		t.log.Debug("TUN UDP endpoint failed", "err", udpErr.String())
		return
	}
	conn := gonet.NewUDPConn(&wq, ep)
	defer conn.Close()

	dialCtx, cancel := context.WithTimeout(t.ctx, socksDialTimeout)
	assoc, err := t.currentSocks().Associate(dialCtx)
	cancel()
	if err != nil {
		t.stats.socksFailures.Add(1)
		t.log.Debug("SOCKS UDP associate failed", "target", target.Address(), "err", err)
		return
	}
	defer assoc.Close()

	t.stats.udpTotal.Add(1)
	t.stats.udpActive.Add(1)
	defer t.stats.udpActive.Add(-1)

	t.relayUDP(conn, assoc, target)
}

// relayUDP moves datagrams between the netstack endpoint and the per-flow
// SOCKS UDP association. The association is torn down after udpIdleTimeout of
// silence in both directions or when the tunnel closes.
func (t *Tunnel) relayUDP(conn *gonet.UDPConn, assoc *socks.UDPAssociation, target socks.Target) {
	ctx, cancel := context.WithCancel(t.ctx)
	defer cancel()
	stop := context.AfterFunc(ctx, func() {
		_ = conn.Close()
		_ = assoc.Close()
	})
	defer stop()

	var last atomic.Int64
	last.Store(time.Now().UnixNano())
	errCh := make(chan error, 2)
	var wg sync.WaitGroup

	wg.Add(1)
	go func() {
		defer wg.Done()
		buf := make([]byte, 65535)
		for {
			n, err := conn.Read(buf)
			if err != nil {
				errCh <- err
				return
			}
			last.Store(time.Now().UnixNano())
			if n == 0 {
				continue
			}
			if err := assoc.Send(ctx, target, buf[:n]); err != nil {
				errCh <- err
				return
			}
		}
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		buf := make([]byte, 65535)
		for {
			_, n, err := assoc.Receive(ctx, buf)
			if err != nil {
				errCh <- err
				return
			}
			last.Store(time.Now().UnixNano())
			if n == 0 {
				continue
			}
			if _, err := conn.Write(buf[:n]); err != nil {
				errCh <- err
				return
			}
		}
	}()

	watchDone := make(chan struct{})
	go func() {
		defer close(watchDone)
		ticker := time.NewTicker(udpWatchInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if time.Since(time.Unix(0, last.Load())) > udpIdleTimeout {
					t.log.Debug("closing idle TUN UDP flow", "target", target.Address())
					cancel()
					return
				}
			}
		}
	}()

	err := <-errCh
	if err != nil && !t.closed.Load() && !errors.Is(err, context.Canceled) {
		t.log.Debug("TUN UDP flow ended", "target", target.Address(), "err", err)
	}
	cancel()
	_ = conn.Close()
	_ = assoc.Close()
	wg.Wait()
	<-watchDone
}
