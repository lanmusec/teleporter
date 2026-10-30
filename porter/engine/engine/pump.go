package engine

import (
	"context"
	"errors"
	"fmt"
	"io"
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
	"github.com/lanmusec/teleporter/shared/sessionauth"
)

const (
	gatewayQueueSize = 256
	reconnectMin     = 500 * time.Millisecond
	reconnectMax     = 10 * time.Second

	directMigrationCooldown   = 30 * time.Second
	directMigrationFailureCap = 3
)

type routeEntry struct {
	Prefix     netip.Prefix
	NetworkUID uint64
	Gateway    peer.ID
}

// accessGrantRoute is an exact helper-selected real access-grant /32. It takes
// precedence over base overlay prefixes so the packet goes to the owner
// gateway.
type accessGrantRoute struct {
	Addr        netip.Addr
	GatewayPeer peer.ID
}

type gatewayEndpoint struct {
	ID          peer.ID
	DisplayName string
	NetworkUID  uint64
	Region      string
	RelayAddrs  []string
	ForwardMode string
	Candidates  []relaysel.Candidate
}

// dataStream is the subset of network.Stream used by a gateway data stream.
// Tests provide net.Pipe or an in-memory implementation.
type dataStream interface {
	io.Reader
	io.Writer
	Close() error
	Reset() error
}

// dataPlane owns the capture device and one relay stream per gateway. It is
// rebuilt by the session whenever the center snapshot changes routing.
type dataPlane struct {
	ctx    context.Context
	cancel context.CancelFunc
	log    *slog.Logger
	tr     *transport.Client
	cap    packetCapture
	vip    netip.Addr

	mu             sync.RWMutex
	routes         []routeEntry
	accessGrants   []accessGrantRoute
	gws            map[peer.ID]*gatewayStream
	sessionTag     [sessionauth.TagSize]byte
	authorizations map[peer.ID]*proto.OverlaySessionAuthorization
	up             *atomic.Uint64
	down           *atomic.Uint64
	direct         bool
	onRelay        func(peer.ID, string)
	onGatewayState func(peer.ID, string, string)
	onGatewayPath  func(peer.ID, string)

	fatal     chan error
	fatalOnce sync.Once
	stopOnce  sync.Once
	wg        sync.WaitGroup
}

func newDataPlane(parent context.Context, log *slog.Logger, tr *transport.Client, capture packetCapture,
	vip netip.Addr, routes []routeEntry, endpoints []gatewayEndpoint, accessGrants []accessGrantRoute,
	sessionTag [sessionauth.TagSize]byte, authorizations map[peer.ID]*proto.OverlaySessionAuthorization,
	up, down *atomic.Uint64, onRelay func(peer.ID, string),
	onGatewayState func(peer.ID, string, string)) *dataPlane {
	ctx, cancel := context.WithCancel(parent)
	dp := &dataPlane{
		ctx: ctx, cancel: cancel, log: log, tr: tr, cap: capture, vip: vip,
		routes:         append([]routeEntry(nil), routes...),
		accessGrants:   append([]accessGrantRoute(nil), accessGrants...),
		sessionTag:     sessionTag,
		authorizations: cloneSessionAuthorizations(authorizations),
		up:             up, down: down, onRelay: onRelay, onGatewayState: onGatewayState,
		fatal: make(chan error, 1),
	}
	dp.gws = dp.makeGateways(routes, endpoints, accessGrants, sessionTag, authorizations)
	return dp
}

func cloneSessionAuthorizations(in map[peer.ID]*proto.OverlaySessionAuthorization) map[peer.ID]*proto.OverlaySessionAuthorization {
	out := make(map[peer.ID]*proto.OverlaySessionAuthorization, len(in))
	for gateway, auth := range in {
		if auth != nil {
			out[gateway] = auth
		}
	}
	return out
}

func (dp *dataPlane) makeGateways(routes []routeEntry, endpoints []gatewayEndpoint,
	accessGrants []accessGrantRoute, sessionTag [sessionauth.TagSize]byte,
	authorizations map[peer.ID]*proto.OverlaySessionAuthorization) map[peer.ID]*gatewayStream {
	used := make(map[peer.ID]struct{}, len(routes)+len(accessGrants))
	for _, r := range routes {
		used[r.Gateway] = struct{}{}
	}
	for _, grant := range accessGrants {
		used[grant.GatewayPeer] = struct{}{}
	}
	out := make(map[peer.ID]*gatewayStream, len(endpoints))
	for _, ep := range endpoints {
		if _, ok := used[ep.ID]; !ok {
			continue
		}
		ctx, cancel := context.WithCancel(dp.ctx)
		out[ep.ID] = &gatewayStream{
			dp: dp, ctx: ctx, cancel: cancel, id: ep.ID, candidates: ep.Candidates,
			tag: sessionTag, auth: authorizations[ep.ID],
			queue: make(chan []byte, gatewayQueueSize),
			done:  make(chan struct{}),
			wake:  make(chan struct{}, 1),
		}
	}
	return out
}

func (dp *dataPlane) Start() {
	if dp.direct {
		dp.wg.Add(1)
		go dp.watchDirect()
	}
	if dp.cap != nil {
		dp.wg.Add(1)
		go dp.readCapture()
	}
	dp.mu.RLock()
	gateways := make([]*gatewayStream, 0, len(dp.gws))
	for _, gs := range dp.gws {
		gateways = append(gateways, gs)
	}
	dp.mu.RUnlock()
	for _, gs := range gateways {
		dp.wg.Add(1)
		go gs.run()
	}
}

// watchDirect reacts to successful DCUtR upgrades by reconnecting the affected
// gateway stream so it can use the new direct connection instead of the old
// relayed one.
func (dp *dataPlane) watchDirect() {
	defer dp.wg.Done()
	for {
		select {
		case <-dp.ctx.Done():
			return
		case pid := <-dp.tr.DirectEvents():
			dp.mu.RLock()
			gs := dp.gws[pid]
			dp.mu.RUnlock()
			if gs != nil {
				gs.requestDirect()
			}
		}
	}
}

// Update swaps the routing table and gateway endpoint set without touching the
// TUN capture. Center revisions that only change gateway/relay endpoints must
// not tear down local routes or the helper journal.
func (dp *dataPlane) Update(routes []routeEntry, endpoints []gatewayEndpoint,
	accessGrants []accessGrantRoute, sessionTag [sessionauth.TagSize]byte,
	authorizations map[peer.ID]*proto.OverlaySessionAuthorization) {
	next := dp.makeGateways(routes, endpoints, accessGrants, sessionTag, authorizations)
	var authUpdates []gatewayAuthUpdate
	dp.mu.Lock()
	previous := dp.gws
	merged := make(map[peer.ID]*gatewayStream, len(next))
	for id, candidate := range next {
		if existing := previous[id]; existing != nil {
			// An active stream for this gateway is unaffected by a relay/ACL
			// update; just replace its failover candidate list.
			existing.setCandidates(candidate.candidates)
			candidate.cancel()
			merged[id] = existing
			authUpdates = append(authUpdates, gatewayAuthUpdate{
				gs: existing, tag: sessionTag, auth: authorizations[id], present: authorizations[id] != nil,
			})
			continue
		}
		merged[id] = candidate
	}
	dp.routes = append([]routeEntry(nil), routes...)
	dp.accessGrants = append([]accessGrantRoute(nil), accessGrants...)
	dp.sessionTag = sessionTag
	dp.authorizations = cloneSessionAuthorizations(authorizations)
	dp.gws = merged
	dp.mu.Unlock()
	for _, update := range authUpdates {
		update.gs.updateAuth(update.tag, update.auth, update.present)
	}
	for id, gs := range previous {
		if merged[id] != gs {
			gs.stop()
			<-gs.done
		}
	}
	for id, gs := range merged {
		if previous[id] != gs {
			dp.wg.Add(1)
			go gs.run()
		}
	}
}

type gatewayAuthUpdate struct {
	gs      *gatewayStream
	tag     [sessionauth.TagSize]byte
	auth    *proto.OverlaySessionAuthorization
	present bool
}

// UpdateSessionAuthorizations renews the token on live streams without
// rebuilding routes. A tag change closes the stream so the next dial sends the
// first-frame authorization for the new session.
func (dp *dataPlane) UpdateSessionAuthorizations(tag [sessionauth.TagSize]byte,
	authorizations map[peer.ID]*proto.OverlaySessionAuthorization) {
	if dp.ctx.Err() != nil {
		return
	}
	dp.mu.Lock()
	dp.sessionTag = tag
	dp.authorizations = cloneSessionAuthorizations(authorizations)
	updates := make([]gatewayAuthUpdate, 0, len(dp.gws))
	for id, gs := range dp.gws {
		auth := authorizations[id]
		updates = append(updates, gatewayAuthUpdate{gs: gs, tag: tag, auth: auth, present: auth != nil})
	}
	dp.mu.Unlock()
	for _, update := range updates {
		update.gs.updateAuth(update.tag, update.auth, update.present)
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
	dp.mu.RLock()
	defer dp.mu.RUnlock()
	for _, grant := range dp.accessGrants {
		if grant.Addr == dst {
			return routeEntry{
				Prefix:  netip.PrefixFrom(grant.Addr, 32),
				Gateway: grant.GatewayPeer,
			}, true
		}
	}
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
	dp.mu.RLock()
	defer dp.mu.RUnlock()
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
		dp.mu.RLock()
		gs := dp.gws[route.Gateway]
		dp.mu.RUnlock()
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
	ctx        context.Context
	cancel     context.CancelFunc
	id         peer.ID
	candidates []relaysel.Candidate
	tag        [sessionauth.TagSize]byte
	auth       *proto.OverlaySessionAuthorization
	queue      chan []byte
	done       chan struct{}
	wake       chan struct{}
	lastState  string
	lastErr    string

	direct          bool
	preferDirect    bool
	fastRetry       bool
	lastMigrate     time.Time
	migrateFailures int

	mu     sync.Mutex
	active *streamConn
}

func (gs *gatewayStream) report(state, lastErr string) {
	if gs.dp.onGatewayState == nil || gs.ctx.Err() != nil {
		return
	}
	if state == gs.lastState && lastErr == gs.lastErr {
		return
	}
	gs.lastState = state
	gs.lastErr = lastErr
	gs.dp.onGatewayState(gs.id, state, lastErr)
}

func (gs *gatewayStream) setCandidates(candidates []relaysel.Candidate) {
	gs.mu.Lock()
	gs.candidates = append([]relaysel.Candidate(nil), candidates...)
	gs.mu.Unlock()
	select {
	case gs.wake <- struct{}{}:
	default:
	}
}

// requestDirect reconnects the gateway stream after a successful DCUtR upgrade
// so the new stream can use the direct connection. The relay stream is closed
// only at migration time; a failed direct reconnect falls back to the relay.
func (gs *gatewayStream) requestDirect() {
	if !gs.dp.direct || gs.ctx.Err() != nil {
		return
	}
	gs.mu.Lock()
	if gs.direct || time.Since(gs.lastMigrate) < directMigrationCooldown ||
		gs.migrateFailures >= directMigrationFailureCap {
		gs.mu.Unlock()
		return
	}
	gs.lastMigrate = time.Now()
	gs.preferDirect = true
	gs.fastRetry = true
	sc := gs.active
	gs.mu.Unlock()
	gs.dp.log.Info("holepunch succeeded; reconnecting data stream for direct path",
		"gateway", gs.id.String())
	if sc != nil {
		sc.close()
		return
	}
	select {
	case gs.wake <- struct{}{}:
	default:
	}
}

func (gs *gatewayStream) candidateList() []relaysel.Candidate {
	gs.mu.Lock()
	defer gs.mu.Unlock()
	return append([]relaysel.Candidate(nil), gs.candidates...)
}

func (gs *gatewayStream) stop() {
	gs.cancel()
	gs.mu.Lock()
	sc := gs.active
	gs.active = nil
	gs.mu.Unlock()
	if sc != nil {
		sc.close()
	}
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

func (gs *gatewayStream) updateAuth(tag [sessionauth.TagSize]byte,
	auth *proto.OverlaySessionAuthorization, present bool) {
	gs.mu.Lock()
	oldTag := gs.tag
	gs.tag = tag
	gs.auth = auth
	sc := gs.active
	gs.mu.Unlock()
	if sc != nil {
		if !present || oldTag != tag || sc.currentTag() != tag {
			sc.close()
		} else {
			sc.setAuth(auth)
		}
	}
	if present {
		select {
		case gs.wake <- struct{}{}:
		default:
		}
	}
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
	idx := 0
	backoff := reconnectMin
outer:
	for {
		gs.mu.Lock()
		hasAuth := gs.auth != nil
		gs.mu.Unlock()
		if !hasAuth {
			gs.dp.log.Warn("gateway has no session authorization", "gateway", gs.id.String())
			gs.report("retrying", "gateway has no session authorization")
			select {
			case <-gs.ctx.Done():
				return
			case <-gs.wake:
				continue
			case <-time.After(reconnectMax):
				continue
			}
		}
		if gs.ctx.Err() != nil {
			return
		}
		candidates := gs.candidateList()
		if len(candidates) == 0 {
			gs.dp.log.Warn("gateway has no relay candidates", "gateway", gs.id.String())
			gs.report("retrying", "gateway has no relay candidates")
			select {
			case <-gs.ctx.Done():
				return
			case <-gs.wake:
				continue
			case <-time.After(reconnectMax):
				continue
			}
		}
		idx %= len(candidates)
		connected := false
		var lastErr error
		for i := 0; i < len(candidates); i++ {
			cand := candidates[(idx+i)%len(candidates)]
			sc, err := gs.open(cand)
			if err != nil {
				lastErr = err
				gs.dp.log.Debug("gateway relay attempt failed",
					"gateway", gs.id.String(), "relay", cand.Relay, "err", err)
				continue
			}
			idx = (idx + i) % len(candidates)
			connected = true
			backoff = reconnectMin
			gs.report("connected", "")
			if gs.dp.onRelay != nil {
				gs.dp.onRelay(gs.id, cand.Relay)
			}
			gs.dp.log.Info("overlay data stream ready",
				"gateway", gs.id.String(), "relay", cand.Relay)
			err = sc.readLoop(gs)
			gs.clearActive(sc)
			sc.close()
			gs.mu.Lock()
			fast := gs.fastRetry
			gs.fastRetry = false
			gs.mu.Unlock()
			if gs.ctx.Err() != nil {
				return
			}
			if fast {
				// The close was planned for a direct-path migration; keep the
				// direct connection and retry the stream immediately.
				backoff = reconnectMin
				continue outer
			}
			gs.dp.log.Warn("overlay data stream ended", "gateway", gs.id.String(), "err", err)
			// Drop any stale paths to the gateway so the next candidate is a
			// fresh relay dial rather than a dead libp2p connection.
			_ = gs.dp.tr.Host().Network().ClosePeer(gs.id)
			idx = (idx + 1) % len(candidates)
			break
		}
		if !connected {
			attrs := []any{"gateway", gs.id.String()}
			if lastErr != nil {
				attrs = append(attrs, "err", lastErr)
			}
			gs.dp.log.Warn("all relay candidates failed", attrs...)
			msg := "all relay candidates failed"
			if lastErr != nil {
				msg = lastErr.Error()
			}
			gs.report("retrying", msg)
		}
		select {
		case <-gs.ctx.Done():
			return
		case <-gs.wake:
			backoff = reconnectMin
			continue
		case <-time.After(backoff):
		}
		backoff *= 2
		if backoff > reconnectMax {
			backoff = reconnectMax
		}
	}
}

func (gs *gatewayStream) open(cand relaysel.Candidate) (*streamConn, error) {
	gs.mu.Lock()
	tag, auth := gs.tag, gs.auth
	gs.mu.Unlock()
	if auth == nil {
		return nil, errors.New("gateway session authorization is not available")
	}
	if err := gs.dp.tr.Connect(gs.ctx, gs.id, []string{cand.Circuit}); err != nil {
		return nil, err
	}
	stream, err := gs.dp.tr.OpenStream(gs.ctx, gs.id, proto.OverlayDataID)
	if err != nil {
		return nil, err
	}
	path := p2p.ConnPath(stream.Conn())
	if path == p2p.PathUnknown || (path == p2p.PathDirect && !gs.dp.direct) {
		_ = stream.Reset()
		if path == p2p.PathDirect {
			return nil, fmt.Errorf("overlay data connection to %s is direct but direct mode is disabled", gs.id)
		}
		return nil, fmt.Errorf("overlay data connection to %s has an unknown path", gs.id)
	}
	sc, err := newStreamConn(gs.dp, stream, tag, auth)
	if err != nil {
		_ = stream.Reset()
		return nil, err
	}
	gs.mu.Lock()
	if gs.closedForAuthChange(tag, auth) {
		gs.mu.Unlock()
		sc.close()
		return nil, errors.New("gateway session authorization changed while opening the stream")
	}
	gs.active = sc
	preferred := gs.preferDirect
	gs.preferDirect = false
	gs.direct = path == p2p.PathDirect
	if gs.direct {
		gs.migrateFailures = 0
	} else if preferred {
		gs.migrateFailures++
	}
	gs.mu.Unlock()
	go sc.writeLoop()
	if gs.dp.onGatewayPath != nil {
		name := "relay"
		if path == p2p.PathDirect {
			name = "direct"
		}
		gs.dp.onGatewayPath(gs.id, name)
	}
	if path == p2p.PathDirect {
		gs.dp.log.Info("overlay data path upgraded to direct", "gateway", gs.id.String())
	} else if preferred {
		gs.dp.log.Warn("holepunch upgrade fell back to relay", "gateway", gs.id.String())
	}
	// A data-plane shutdown must not wait for a healthy gateway stream to end
	// on its own; close it so readLoop can return promptly.
	go func() {
		select {
		case <-gs.ctx.Done():
			sc.close()
		case <-sc.done:
		}
	}()
	return sc, nil
}

// closedForAuthChange reports whether the authorization snapshot used to open
// the stream is already stale. Callers must hold gs.mu.
func (gs *gatewayStream) closedForAuthChange(tag [sessionauth.TagSize]byte,
	auth *proto.OverlaySessionAuthorization) bool {
	return gs.tag != tag || gs.auth != auth
}

type streamConn struct {
	stream dataStream
	tag    [sessionauth.TagSize]byte
	queue  chan []byte
	authCh chan streamAuthFrame
	done   chan struct{}
	once   sync.Once
	dp     *dataPlane
}

type streamAuthFrame struct {
	tag  [sessionauth.TagSize]byte
	auth *proto.OverlaySessionAuthorization
}

// newStreamConn writes the mandatory first TypeSessionAuth frame before any
// packet is queued. The caller starts writeLoop only after this succeeds.
func newStreamConn(dp *dataPlane, stream dataStream, tag [sessionauth.TagSize]byte,
	auth *proto.OverlaySessionAuthorization) (*streamConn, error) {
	if auth == nil {
		return nil, errors.New("engine: nil session authorization")
	}
	body, err := sessionauth.Encode(auth)
	if err != nil {
		return nil, err
	}
	if err := overlaydata.WriteSessionFrame(stream, overlaydata.TypeSessionAuth, tag, body); err != nil {
		return nil, err
	}
	return &streamConn{
		stream: stream, tag: tag,
		queue:  make(chan []byte, gatewayQueueSize),
		authCh: make(chan streamAuthFrame, 1),
		done:   make(chan struct{}),
		dp:     dp,
	}, nil
}

func (sc *streamConn) currentTag() [sessionauth.TagSize]byte {
	return sc.tag
}

// setAuth queues the latest renewal. A full queue drops the older renewal
// because only the most recent signed authorization matters.
func (sc *streamConn) setAuth(auth *proto.OverlaySessionAuthorization) {
	if auth == nil {
		return
	}
	frame := streamAuthFrame{tag: sc.tag, auth: auth}
	select {
	case sc.authCh <- frame:
	default:
		select {
		case <-sc.authCh:
		default:
		}
		select {
		case sc.authCh <- frame:
		default:
		}
	}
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
		case frame := <-sc.authCh:
			body, err := sessionauth.Encode(frame.auth)
			if err == nil && frame.tag == sc.currentTag() {
				err = overlaydata.WriteSessionFrame(sc.stream, overlaydata.TypeSessionAuth, frame.tag, body)
			}
			if err != nil {
				sc.failWrite(err)
				return
			}
		case packet := <-sc.queue:
			if err := overlaydata.WriteSessionFrame(sc.stream, overlaydata.TypeIPv4, sc.currentTag(), packet); err != nil {
				sc.failWrite(err)
				return
			}
		}
	}
}

func (sc *streamConn) failWrite(err error) {
	sc.dp.log.Debug("overlay data write failed", "err", err)
	_ = sc.stream.Reset()
	sc.close()
}

func (sc *streamConn) readLoop(gs *gatewayStream) error {
	defer sc.close()
	for {
		typ, tag, packet, err := overlaydata.ReadSessionFrame(sc.stream)
		if err != nil {
			if sc.dp.ctx.Err() != nil || errors.Is(err, network.ErrReset) {
				return nil
			}
			return err
		}
		if typ != overlaydata.TypeIPv4 {
			sc.dp.log.Debug("dropping non-packet gateway frame", "type", typ)
			continue
		}
		if tag != sc.currentTag() {
			sc.dp.log.Debug("dropping return packet with a stale session tag")
			continue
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
