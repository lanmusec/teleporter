package engine

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"

	"github.com/lanmusec/teleporter/porter/engine/transport"
	proto "github.com/lanmusec/teleporter/proto"
	"github.com/lanmusec/teleporter/shared/overlaydata"
	"github.com/lanmusec/teleporter/shared/p2p"
	"github.com/lanmusec/teleporter/shared/relaysel"
)

const (
	gatewayQueueSize = 256
	reconnectMin     = 500 * time.Millisecond
	reconnectMax     = 10 * time.Second
)

type routeEntry struct {
	Prefix     netip.Prefix
	NetworkUID uint64
	Gateway    peer.ID
}

type gatewayEndpoint struct {
	ID          peer.ID
	NetworkUID  uint64
	Region      string
	RelayAddrs  []string
	ForwardMode string
	Candidates  []relaysel.Candidate
}

// dataPlane owns the capture device and one relay stream per gateway. It is
// rebuilt by the session whenever the center snapshot changes routing.
type dataPlane struct {
	ctx     context.Context
	cancel  context.CancelFunc
	log     *slog.Logger
	tr      *transport.Client
	cap     packetCapture
	vip     netip.Addr
	routes  []routeEntry
	gws     map[peer.ID]*gatewayStream
	up      *atomic.Uint64
	down    *atomic.Uint64
	onRelay func(peer.ID, string)

	fatal     chan error
	fatalOnce sync.Once
	stopOnce  sync.Once
	wg        sync.WaitGroup
}

func newDataPlane(parent context.Context, log *slog.Logger, tr *transport.Client, capture packetCapture,
	vip netip.Addr, routes []routeEntry, endpoints []gatewayEndpoint,
	up, down *atomic.Uint64, onRelay func(peer.ID, string)) *dataPlane {
	ctx, cancel := context.WithCancel(parent)
	dp := &dataPlane{
		ctx: ctx, cancel: cancel, log: log, tr: tr, cap: capture, vip: vip,
		routes: append([]routeEntry(nil), routes...),
		gws:    make(map[peer.ID]*gatewayStream),
		up:     up, down: down, onRelay: onRelay,
		fatal: make(chan error, 1),
	}
	for _, ep := range endpoints {
		if _, used := dp.routeGateway(ep.ID); !used {
			continue
		}
		gs := &gatewayStream{
			dp: dp, id: ep.ID, candidates: ep.Candidates,
			queue: make(chan []byte, gatewayQueueSize),
			done:  make(chan struct{}),
		}
		dp.gws[ep.ID] = gs
	}
	return dp
}

func (dp *dataPlane) routeGateway(id peer.ID) (peer.ID, bool) {
	for _, r := range dp.routes {
		if r.Gateway == id {
			return id, true
		}
	}
	return "", false
}

func (dp *dataPlane) Start() {
	if dp.cap != nil {
		dp.wg.Add(1)
		go dp.readCapture()
	}
	for _, gs := range dp.gws {
		dp.wg.Add(1)
		go gs.run()
	}
}

func (dp *dataPlane) Fatal() <-chan error { return dp.fatal }

func (dp *dataPlane) fail(err error) {
	if dp.ctx.Err() != nil {
		return
	}
	dp.fatalOnce.Do(func() {
		select {
		case dp.fatal <- err:
		default:
		}
	})
}

func (dp *dataPlane) Stop() {
	dp.stopOnce.Do(func() {
		// Cancel first so the capture read error is recognized as shutdown and
		// does not surface as a session failure.
		dp.cancel()
		if dp.cap != nil {
			_ = dp.cap.Close()
		}
		dp.wg.Wait()
	})
}

func (dp *dataPlane) lookupRoute(dst netip.Addr) (routeEntry, bool) {
	var best routeEntry
	found := false
	for _, r := range dp.routes {
		if !r.Prefix.Contains(dst) {
			continue
		}
		if !found || r.Prefix.Bits() > best.Prefix.Bits() {
			best, found = r, true
		}
	}
	return best, found
}

func (dp *dataPlane) sourceAllowed(src netip.Addr) bool {
	for _, r := range dp.routes {
		if r.Prefix.Contains(src) {
			return true
		}
	}
	return false
}

func packetEndpoints(packet []byte) (netip.Addr, netip.Addr, error) {
	if err := overlaydata.ValidateIPv4(packet); err != nil {
		return netip.Addr{}, netip.Addr{}, err
	}
	src := netip.AddrFrom4([4]byte{packet[12], packet[13], packet[14], packet[15]})
	dst := netip.AddrFrom4([4]byte{packet[16], packet[17], packet[18], packet[19]})
	return src, dst, nil
}

func (dp *dataPlane) readCapture() {
	defer dp.wg.Done()
	buf := make([]byte, 65535)
	for {
		n, err := dp.cap.Read(buf)
		if err != nil {
			if dp.ctx.Err() == nil {
				dp.fail(fmt.Errorf("engine: capture read: %w", err))
			}
			return
		}
		packet := buf[:n]
		src, dst, err := packetEndpoints(packet)
		if err != nil {
			dp.log.Debug("dropping malformed capture packet", "err", err)
			continue
		}
		if src != dp.vip {
			dp.log.Debug("dropping capture packet with unexpected source", "src", src, "vip", dp.vip)
			continue
		}
		route, ok := dp.lookupRoute(dst)
		if !ok {
			dp.log.Debug("dropping capture packet with unmapped destination", "dst", dst)
			continue
		}
		gs := dp.gws[route.Gateway]
		if gs == nil {
			continue
		}
		if gs.send(packet) {
			dp.up.Add(uint64(n))
		}
	}
}

type gatewayStream struct {
	dp         *dataPlane
	id         peer.ID
	candidates []relaysel.Candidate
	queue      chan []byte
	done       chan struct{}

	mu     sync.Mutex
	active *streamConn
}

func (gs *gatewayStream) send(packet []byte) bool {
	gs.mu.Lock()
	sc := gs.active
	gs.mu.Unlock()
	if sc == nil {
		return false
	}
	select {
	case sc.queue <- append([]byte(nil), packet...):
		return true
	case <-gs.done:
		return false
	default:
		gs.dp.log.Debug("gateway queue full", "gateway", gs.id.String())
		return false
	}
}

func (gs *gatewayStream) setActive(sc *streamConn) {
	gs.mu.Lock()
	gs.active = sc
	gs.mu.Unlock()
}

func (gs *gatewayStream) clearActive(sc *streamConn) {
	gs.mu.Lock()
	if gs.active == sc {
		gs.active = nil
	}
	gs.mu.Unlock()
}

func (gs *gatewayStream) run() {
	defer gs.dp.wg.Done()
	defer close(gs.done)
	if len(gs.candidates) == 0 {
		gs.dp.log.Warn("gateway has no relay candidates", "gateway", gs.id.String())
		return
	}
	idx := 0
	backoff := reconnectMin
	for {
		if gs.dp.ctx.Err() != nil {
			return
		}
		connected := false
		for i := 0; i < len(gs.candidates); i++ {
			cand := gs.candidates[(idx+i)%len(gs.candidates)]
			sc, err := gs.open(cand)
			if err != nil {
				gs.dp.log.Debug("gateway relay attempt failed",
					"gateway", gs.id.String(), "relay", cand.Relay, "err", err)
				continue
			}
			idx = (idx + i) % len(gs.candidates)
			connected = true
			backoff = reconnectMin
			gs.setActive(sc)
			if gs.dp.onRelay != nil {
				gs.dp.onRelay(gs.id, cand.Relay)
			}
			gs.dp.log.Info("overlay data stream ready",
				"gateway", gs.id.String(), "relay", cand.Relay)
			err = sc.readLoop(gs)
			gs.clearActive(sc)
			sc.close()
			if gs.dp.ctx.Err() != nil {
				return
			}
			gs.dp.log.Warn("overlay data stream ended", "gateway", gs.id.String(), "err", err)
			idx = (idx + 1) % len(gs.candidates)
			break
		}
		if !connected {
			gs.dp.log.Warn("all relay candidates failed", "gateway", gs.id.String())
		}
		select {
		case <-gs.dp.ctx.Done():
			return
		case <-time.After(backoff):
		}
		backoff *= 2
		if backoff > reconnectMax {
			backoff = reconnectMax
		}
	}
}

func (gs *gatewayStream) open(cand relaysel.Candidate) (*streamConn, error) {
	if err := gs.dp.tr.Connect(gs.dp.ctx, gs.id, []string{cand.Circuit}); err != nil {
		return nil, err
	}
	stream, err := gs.dp.tr.OpenStream(gs.dp.ctx, gs.id, proto.OverlayDataID)
	if err != nil {
		return nil, err
	}
	if !p2p.IsRelayed(stream.Conn()) {
		_ = stream.Reset()
		return nil, fmt.Errorf("overlay data connection to %s is not relayed", gs.id)
	}
	sc := &streamConn{
		stream: stream,
		queue:  make(chan []byte, gatewayQueueSize),
		done:   make(chan struct{}),
		dp:     gs.dp,
	}
	go sc.writeLoop()
	// A data-plane shutdown must not wait for a healthy gateway stream to end
	// on its own; close it so readLoop can return promptly.
	go func() {
		select {
		case <-gs.dp.ctx.Done():
			sc.close()
		case <-sc.done:
		}
	}()
	return sc, nil
}

type streamConn struct {
	stream network.Stream
	queue  chan []byte
	done   chan struct{}
	once   sync.Once
	dp     *dataPlane
}

func (sc *streamConn) close() {
	sc.once.Do(func() {
		close(sc.done)
		_ = sc.stream.Close()
	})
}

func (sc *streamConn) writeLoop() {
	for {
		select {
		case <-sc.done:
			return
		case packet := <-sc.queue:
			if err := overlaydata.WriteFrame(sc.stream, packet); err != nil {
				sc.dp.log.Debug("overlay data write failed", "err", err)
				_ = sc.stream.Reset()
				sc.close()
				return
			}
		}
	}
}

func (sc *streamConn) readLoop(gs *gatewayStream) error {
	defer sc.close()
	for {
		packet, err := overlaydata.ReadFrame(sc.stream)
		if err != nil {
			if sc.dp.ctx.Err() != nil || errors.Is(err, network.ErrReset) {
				return nil
			}
			return err
		}
		_, dst, err := packetEndpoints(packet)
		if err != nil {
			continue
		}
		if dst != sc.dp.vip {
			sc.dp.log.Debug("dropping return packet for another VIP", "dst", dst, "vip", sc.dp.vip)
			continue
		}
		if sc.dp.cap == nil {
			continue
		}
		if _, err := sc.dp.cap.Write(packet); err != nil {
			sc.dp.fail(fmt.Errorf("engine: capture write: %w", err))
			return err
		}
		sc.dp.down.Add(uint64(len(packet)))
	}
}
