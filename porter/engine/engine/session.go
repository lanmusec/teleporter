package engine

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	protobuf "google.golang.org/protobuf/proto"

	"github.com/lanmusec/teleporter/porter/engine/center"
	"github.com/lanmusec/teleporter/porter/engine/transport"
	proto "github.com/lanmusec/teleporter/proto"
	"github.com/lanmusec/teleporter/shared/devicecred"
	"github.com/lanmusec/teleporter/shared/helperapi"
	"github.com/lanmusec/teleporter/shared/overlayclient"
	"github.com/lanmusec/teleporter/shared/relaysel"
	"github.com/lanmusec/teleporter/shared/sessionauth"
	"github.com/lanmusec/teleporter/shared/version"
)

const (
	heartbeatCallTimeout = 10 * time.Second
	refreshCheckInterval = 30 * time.Second
	refreshLead          = 10 * time.Minute
	startupTimeout       = 30 * time.Second
	updateQueueSize      = 8
)

// syncInterval is a variable so tests can drive the sync loop quickly.
var syncInterval = 30 * time.Second

// centerSnapshot is the validated client view of the center's join/sync reply.
type centerSnapshot struct {
	vip          netip.Addr
	routes       []routeEntry
	accessGrants []AccessGrantView
	endpoints    []gatewayEndpoint
	relayNames   map[string]string
	revision     uint64
	renew        time.Duration

	sessionTag            [sessionauth.TagSize]byte
	sessionAuthorizations map[peer.ID]*proto.OverlaySessionAuthorization
	tagEpoch              uint64
}

func prefixStrings(prefixes []netip.Prefix) []string {
	out := make([]string, 0, len(prefixes))
	for _, p := range prefixes {
		out = append(out, p.String())
	}
	return out
}

func (s *centerSnapshot) prefixes() []netip.Prefix {
	out := make([]netip.Prefix, 0, len(s.routes))
	for _, r := range s.routes {
		out = append(out, r.Prefix)
	}
	return out
}

func (s *centerSnapshot) routeViews() []RouteView {
	out := make([]RouteView, 0, len(s.routes))
	for _, r := range s.routes {
		v := RouteView{VirtualPrefix: r.Prefix.String(), NetworkUID: r.NetworkUID, GatewayPeer: r.Gateway.String()}
		if ep := s.endpoint(r.Gateway); ep != nil {
			v.GatewayDisplayName = ep.DisplayName
			v.RelayAddrs = append([]string(nil), ep.RelayAddrs...)
		}
		out = append(out, v)
	}
	return out
}

func (s *centerSnapshot) accessGrantViews() []AccessGrantView {
	return append([]AccessGrantView(nil), s.accessGrants...)
}

// relayNamesByAddr maps every usable relay address to its display name.
func (s *centerSnapshot) relayNamesByAddr() map[string]string {
	if len(s.relayNames) == 0 {
		return nil
	}
	out := make(map[string]string)
	for _, ep := range s.endpoints {
		for _, candidate := range ep.Candidates {
			if name := s.relayNames[candidate.RelayInfo.ID.String()]; name != "" {
				out[candidate.Relay] = name
			}
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func relayNamesFromProto(raw []*proto.OverlayRelay) map[string]string {
	if len(raw) == 0 {
		return nil
	}
	out := make(map[string]string, len(raw))
	for _, relay := range raw {
		if relay == nil || len(relay.GetPeerId()) == 0 {
			continue
		}
		name := strings.TrimSpace(relay.GetDisplayName())
		if name == "" {
			continue
		}
		out[peer.ID(relay.GetPeerId()).String()] = name
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func (s *centerSnapshot) gatewayViews() []GatewayView {
	out := make([]GatewayView, 0, len(s.endpoints))
	for _, ep := range s.endpoints {
		addrs := make([]string, 0, len(ep.Candidates))
		for _, c := range ep.Candidates {
			addrs = append(addrs, c.Circuit)
		}
		out = append(out, GatewayView{
			PeerID: ep.ID.String(), DisplayName: ep.DisplayName,
			NetworkUID: ep.NetworkUID, Region: ep.Region,
			RelayAddrs: append([]string(nil), ep.RelayAddrs...), Addrs: addrs,
			ForwardMode: ep.ForwardMode,
		})
	}
	return out
}

func (s *centerSnapshot) endpoint(id peer.ID) *gatewayEndpoint {
	for i := range s.endpoints {
		if s.endpoints[i].ID == id {
			return &s.endpoints[i]
		}
	}
	return nil
}

func (s *centerSnapshot) primaryGateway() (peer.ID, string) {
	if len(s.endpoints) == 0 {
		return "", ""
	}
	ep := s.endpoints[0]
	relay := ""
	if len(ep.Candidates) > 0 {
		relay = ep.Candidates[0].Relay
	}
	return ep.ID, relay
}

type session struct {
	e       *Engine
	log     *slog.Logger
	ctx     context.Context
	cancel  context.CancelFunc
	ready   chan error
	done    chan struct{}
	updates chan *centerSnapshot
	recover chan dataPlaneFailure
	tr      *transport.Client
	overlay *overlayclient.Client

	stateMu      sync.RWMutex
	current      *centerSnapshot
	dp           *dataPlane
	captureState string
	renew        time.Duration
	tagEpoch     uint64
	// rejoinActive covers the window between sending a Join and applying its
	// new tag. A supersede response to an old-tag request during that window
	// belongs to the session the Join is replacing.
	rejoinActive bool
	// accessGrantResults is the helper's final access decision for current.accessGrants.
	// It is kept separate from the center snapshot so a local fallback does not
	// trigger a policy reapply.
	accessGrantResults []helperapi.AccessGrantRouteResult

	fatalOnce  sync.Once
	fatalState string
	fatalCode  string
	fatalMsg   string

	loops sync.WaitGroup
}

func newSession(e *Engine, tr *transport.Client, overlay *overlayclient.Client, renew time.Duration) *session {
	ctx, cancel := context.WithCancel(context.Background())
	if renew <= 0 {
		renew = 30 * time.Second
	}
	return &session{
		e: e, log: e.log, ctx: ctx, cancel: cancel,
		ready:   make(chan error, 1),
		done:    make(chan struct{}),
		updates: make(chan *centerSnapshot, updateQueueSize),
		recover: make(chan dataPlaneFailure, 1),
		tr:      tr, overlay: overlay,
		renew: renew,
	}
}

// startSession joins the overlay and blocks until the capture and data plane
// have been initialized. Heartbeats and reconnects continue in the background.
func (e *Engine) startSession(ctx context.Context) error {
	e.mu.Lock()
	tr, oc, gater := e.tr, e.overlay, e.gater
	renew := 30 * time.Second
	e.mu.Unlock()
	if tr == nil || oc == nil {
		return errors.New("engine: transport is not initialized")
	}
	if e.settings.HelperSocket != "" {
		preflightCtx, cancel := context.WithTimeout(ctx, helperPreflightTimeout)
		err := preflightHelper(preflightCtx, e.settings)
		cancel()
		if err != nil {
			return &Error{Code: "helper_unavailable", Message: fmt.Sprintf(
				"net-helper is not ready: %v; start or repair net-helper, then retry", err)}
		}
	}

	s := newSession(e, tr, oc, renew)
	joinCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	snap, err := s.join(joinCtx)
	cancel()
	if err != nil {
		s.cancel()
		return err
	}
	s.renew = snap.renew
	if snap.renew > 0 {
		// Keep the renewal cadence from the center for heartbeat scheduling.
		s.stateMu.Lock()
		s.renew = snap.renew
		s.stateMu.Unlock()
	}

	e.mu.Lock()
	if e.tr != tr || e.overlay != oc {
		e.mu.Unlock()
		s.cancel()
		return errors.New("engine: session superseded during startup")
	}
	e.session = s
	e.cancel = s.cancel
	e.done = s.done
	e.state = StateConnecting
	e.lastErr = ""
	if gater != nil {
		ids := make([]peer.ID, 0, len(snap.endpoints))
		for _, ep := range snap.endpoints {
			ids = append(ids, ep.ID)
		}
		gater.SetGateways(ids)
	}
	e.mu.Unlock()

	go e.watchSession(s)
	go s.run(snap)

	select {
	case err := <-s.ready:
		if err != nil {
			return err
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(startupTimeout):
		return errors.New("engine: overlay session startup timed out")
	}
}

func (e *Engine) watchSession(s *session) {
	<-s.done
	e.mu.Lock()
	if e.session != s {
		e.mu.Unlock()
		return
	}
	tr := e.tr
	e.session = nil
	e.cancel, e.done = nil, nil
	e.tr, e.center, e.overlay, e.gater = nil, nil, nil, nil
	e.centerAddr = ""
	e.captureState = "disabled"
	e.vip = netip.Addr{}
	e.routes, e.accessGrants, e.gateways = nil, nil, nil
	e.revision = 0
	e.activeRelay = ""
	e.activeRelayName = ""
	e.relayNames = nil
	state, msg := s.fatalState, s.fatalMsg
	code := s.fatalCode
	if state == "" {
		state = StateError
		if msg == "" {
			msg = "overlay session ended unexpectedly"
		}
	}
	e.state = state
	e.lastErr = msg
	e.mu.Unlock()
	if tr != nil {
		_ = tr.Close()
	}
	e.emitEvent("status.changed", e.Status())
	if msg != "" {
		data := map[string]string{"message": msg}
		if code != "" {
			data["code"] = code
		}
		e.emitEvent("error", data)
	}
}

func (s *session) run(initial *centerSnapshot) {
	defer func() {
		s.cancel()
		s.stopDataPlane()
		s.loops.Wait()
		close(s.done)
	}()
	if err := s.apply(initial); err != nil {
		s.reportFatal(StateError, err.Error())
		s.ready <- err
		return
	}
	s.ready <- nil
	s.startLoops()
	for {
		select {
		case <-s.ctx.Done():
			return
		case snap := <-s.updates:
			if err := s.apply(snap); err != nil {
				s.log.Error("apply overlay snapshot", "err", err)
				s.reportFatal(StateError, err.Error())
				return
			}
		case failure := <-s.recover:
			if err := s.recoverCapture(failure); err != nil {
				if s.ctx.Err() != nil {
					return
				}
				s.log.Error("capture recovery failed", "err", err)
				s.reportFatal(StateError, err.Error())
				return
			}
		}
	}
}

type dataPlaneFailure struct {
	dp  *dataPlane
	err error
}

// recoverCapture rebuilds the local capture and data plane after the TUN or
// net-helper conduit disappeared (for example, a helper restart). The overlay
// control session stays online and the center lease continues to be renewed.
func (s *session) recoverCapture(failure dataPlaneFailure) error {
	s.stateMu.RLock()
	current := s.current
	isCurrent := s.dp == failure.dp
	s.stateMu.RUnlock()
	if !isCurrent || current == nil {
		return nil
	}
	s.log.Warn("local capture failed; rebuilding", "err", failure.err)
	s.e.mu.Lock()
	s.e.state = StateConnecting
	s.e.captureState = "restarting"
	s.e.activeRelay = ""
	s.e.activeRelayName = ""
	s.e.lastErr = ""
	s.e.mu.Unlock()
	s.e.emitEvent("status.changed", s.e.Status())

	deadline := time.Now().Add(60 * time.Second)
	backoff := 500 * time.Millisecond
	for {
		if s.ctx.Err() != nil {
			return s.ctx.Err()
		}
		s.stopDataPlane()
		bundle, err := s.buildCapture(current)
		if err == nil {
			s.orderEndpoints(current)
			s.e.clearGatewayStates()
			dp := newDataPlane(s.ctx, s.log, s.tr, bundle.capture, current.vip, current.routes, current.endpoints,
				activeAccessGrantRoutes(current.accessGrants, bundle.accessGrants),
				current.sessionTag, current.sessionAuthorizations,
				&s.e.trafficUp, &s.e.trafficDown, s.onRelay,
				func(id peer.ID, state, lastErr string) {
					s.e.reportGatewayState(id.String(), state, lastErr)
				})
			dp.direct = !s.e.settings.RelayOnly
			dp.onGatewayPath = func(id peer.ID, path string) {
				s.e.reportGatewayPath(id.String(), path)
			}
			dp.Start()
			s.stateMu.Lock()
			s.dp = dp
			s.captureState = bundle.state
			s.accessGrantResults = bundle.accessGrants
			s.stateMu.Unlock()
			go s.watchDataPlane(dp)
			s.publish(current)
			s.log.Info("local capture recovered")
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("capture recovery timed out: %w", err)
		}
		s.log.Warn("capture rebuild failed; retrying", "err", err, "backoff", backoff)
		select {
		case <-s.ctx.Done():
			return s.ctx.Err()
		case <-time.After(backoff):
		}
		backoff *= 2
		if backoff > 5*time.Second {
			backoff = 5 * time.Second
		}
	}
}

type captureBuild struct {
	capture      packetCapture
	state        string
	accessGrants []helperapi.AccessGrantRouteResult
}

func (s *session) buildCapture(snap *centerSnapshot) (*captureBuild, error) {
	plans := accessGrantRoutePlans(snap.accessGrants)
	switch {
	case s.e.settings.HelperSocket != "":
		if len(snap.routes) == 0 {
			return nil, errors.New("engine: center returned no overlay routes; cannot start net-helper")
		}
		capture, err := createHelperCapture(s.ctx, s.e.settings, snap.vip.String(), prefixStrings(snap.prefixes()), plans)
		if err != nil {
			return nil, err
		}
		results := append([]helperapi.AccessGrantRouteResult(nil), capture.accessGrants...)
		return &captureBuild{capture: capture, state: "helper:" + capture.Name(), accessGrants: results}, nil
	case s.e.settings.EnableCapture:
		if len(snap.routes) == 0 {
			return nil, errors.New("engine: center returned no overlay routes; cannot install capture")
		}
		capture, err := createCapture(s.e.settings.TunName, snap.vip, snap.prefixes(), s.e.settings.MTU)
		if err != nil {
			return nil, err
		}
		// The headless capture does not install per-access-grant routes; virtual
		// access remains available through the base prefixes.
		return &captureBuild{
			capture: capture, state: "tun:" + capture.Name(),
			accessGrants: synthesizeVirtualResults(snap.accessGrants, "capture_unsupported"),
		}, nil
	default:
		return &captureBuild{
			state:        "disabled",
			accessGrants: synthesizeVirtualResults(snap.accessGrants, "capture_disabled"),
		}, nil
	}
}

func (s *session) reportFatal(state, msg string) {
	s.reportFatalCode(state, "", msg)
}

func (s *session) reportFatalCode(state, code, msg string) {
	s.fatalOnce.Do(func() {
		s.fatalState, s.fatalCode, s.fatalMsg = state, code, msg
		s.cancel()
	})
}

var errSessionTagChanged = errors.New("engine: center changed the session tag without a new join")

// errStaleSessionSupersede marks a CODE_SESSION_SUPERSEDED response to a
// request that was sent with a session tag/epoch a local rejoin has since
// replaced. It belongs to the old session, so it is not fatal.
var errStaleSessionSupersede = errors.New("engine: center superseded a request from a replaced session tag")

// sessionRequest is the session tag/epoch a Sync or Heartbeat was sent with.
type sessionRequest struct {
	tag   [sessionauth.TagSize]byte
	epoch uint64
}

// staleSupersede reports whether err is a CODE_SESSION_SUPERSEDED response to
// req after a rejoin advanced the session or while a rejoin is still in
// flight. The center rejects a request whose tag no longer matches the current
// session; when that old request was sent by this engine, the response
// describes the session the rejoin is replacing and must not stop the new one.
// The next request carries the current tag. A supersede response for the
// current tag/epoch once no rejoin is pending keeps its fatal classification.
func (s *session) staleSupersede(err error, req sessionRequest) bool {
	if overlayCode(err) != proto.OverlayError_CODE_SESSION_SUPERSEDED {
		return false
	}
	s.stateMu.RLock()
	replaced := s.current != nil &&
		(s.rejoinActive || req.epoch < s.tagEpoch || req.tag != s.current.sessionTag)
	epoch := s.tagEpoch
	s.stateMu.RUnlock()
	if !replaced {
		return false
	}
	s.log.Info("ignoring supersede response for a replaced session tag",
		"request_epoch", req.epoch, "session_epoch", epoch)
	return true
}

// parseSessionState validates the center session fields before any of them
// reach a data stream. The engine does not verify signatures; the gateway does.
func parseSessionState(tag []byte, raw []*proto.OverlaySessionAuthorization) ([sessionauth.TagSize]byte, map[peer.ID]*proto.OverlaySessionAuthorization, error) {
	var parsed [sessionauth.TagSize]byte
	if len(tag) != sessionauth.TagSize {
		return parsed, nil, fmt.Errorf("engine: center session_tag length %d, want %d", len(tag), sessionauth.TagSize)
	}
	copy(parsed[:], tag)
	authorizations := make(map[peer.ID]*proto.OverlaySessionAuthorization, len(raw))
	for i, auth := range raw {
		if auth == nil {
			return parsed, nil, fmt.Errorf("engine: session authorization %d is nil", i+1)
		}
		if auth.GetVersion() != sessionauth.Version {
			return parsed, nil, fmt.Errorf("engine: session authorization %d version %d", i+1, auth.GetVersion())
		}
		if !bytes.Equal(auth.GetSessionTag(), parsed[:]) {
			return parsed, nil, fmt.Errorf("engine: session authorization %d session_tag does not match the response", i+1)
		}
		gateway, err := peer.IDFromBytes(auth.GetGatewayPeerId())
		if err != nil || gateway.Validate() != nil {
			return parsed, nil, fmt.Errorf("engine: session authorization %d invalid gateway_peer_id", i+1)
		}
		if _, exists := authorizations[gateway]; exists {
			return parsed, nil, fmt.Errorf("engine: duplicate session authorization for gateway %s", gateway)
		}
		authorizations[gateway] = auth
	}
	return parsed, authorizations, nil
}

func applySessionState(snap *centerSnapshot, tag []byte, raw []*proto.OverlaySessionAuthorization) error {
	parsed, authorizations, err := parseSessionState(tag, raw)
	if err != nil {
		return err
	}
	snap.sessionTag = parsed
	snap.sessionAuthorizations = authorizations
	return nil
}

func staleSnapshot(prev, next *centerSnapshot) bool {
	return prev != nil && next != nil && next.tagEpoch < prev.tagEpoch
}

// refreshSessionAuthorizations applies a heartbeat's renewed authorizations to
// the current tag and every open stream. A different tag is only legal through
// Join, so it is a protocol failure rather than an implicit rejoin.
func (s *session) refreshSessionAuthorizations(tag []byte, raw []*proto.OverlaySessionAuthorization) error {
	parsed, authorizations, err := parseSessionState(tag, raw)
	if err != nil {
		return err
	}
	s.stateMu.Lock()
	current := s.current
	if current == nil {
		s.stateMu.Unlock()
		return errors.New("engine: heartbeat arrived without an active snapshot")
	}
	if current.sessionTag != parsed {
		s.stateMu.Unlock()
		return errSessionTagChanged
	}
	next := *current
	next.sessionAuthorizations = authorizations
	s.current = &next
	dp := s.dp
	s.stateMu.Unlock()
	if dp != nil {
		dp.UpdateSessionAuthorizations(parsed, authorizations)
	}
	return nil
}

func (s *session) apply(snap *centerSnapshot) error {
	s.stateMu.RLock()
	prev, oldDP, prevResults := s.current, s.dp, s.accessGrantResults
	s.stateMu.RUnlock()

	if staleSnapshot(prev, snap) {
		return nil
	}
	if prev != nil && snapshotEqual(prev, snap) {
		return nil
	}
	authChanged := !sameSessionAuthorizations(prev, snap)
	captureChanged := oldDP == nil || !sameCaptureTopology(prev, snap)
	dataChanged := !sameDataTopology(prev, snap)
	accessGrantChanged := !sameAccessGrants(prev, snap)
	if captureChanged {
		s.stopDataPlane()
		bundle, err := s.buildCapture(snap)
		if err != nil {
			return err
		}
		s.orderEndpoints(snap)
		s.e.clearGatewayStates()
		dp := newDataPlane(s.ctx, s.log, s.tr, bundle.capture, snap.vip, snap.routes, snap.endpoints,
			activeAccessGrantRoutes(snap.accessGrants, bundle.accessGrants),
			snap.sessionTag, snap.sessionAuthorizations,
			&s.e.trafficUp, &s.e.trafficDown, s.onRelay,
			func(id peer.ID, state, lastErr string) {
				s.e.reportGatewayState(id.String(), state, lastErr)
			})
		dp.Start()
		s.stateMu.Lock()
		s.dp = dp
		s.current = snap
		s.captureState = bundle.state
		s.accessGrantResults = bundle.accessGrants
		s.renew = snap.renew
		s.stateMu.Unlock()
		go s.watchDataPlane(dp)
		s.log.Info("overlay capture ready", "vip", snap.vip.String(), "routes", len(snap.routes),
			"access_grants", len(snap.accessGrants))
	} else {
		results := prevResults
		if accessGrantChanged {
			updated, err := s.updateAccessGrants(oldDP, snap)
			if err != nil {
				return err
			}
			results = updated
		}
		if dataChanged || accessGrantChanged {
			s.orderEndpoints(snap)
			oldDP.Update(snap.routes, snap.endpoints,
				activeAccessGrantRoutes(snap.accessGrants, results),
				snap.sessionTag, snap.sessionAuthorizations)
			s.log.Info("overlay data plane updated", "routes", len(snap.routes),
				"gateways", len(snap.endpoints), "access_grants", len(snap.accessGrants))
		} else if authChanged {
			oldDP.UpdateSessionAuthorizations(snap.sessionTag, snap.sessionAuthorizations)
		}
		s.stateMu.Lock()
		s.current = snap
		s.accessGrantResults = results
		s.renew = snap.renew
		s.stateMu.Unlock()
	}
	s.publish(snap)
	return nil
}

// updateAccessGrants asks the active helper to replace its access-grant /32
// plan. The helper's result is authoritative because only it can see local route
// conflicts. A non-helper capture falls back to virtual access.
func (s *session) updateAccessGrants(dp *dataPlane, snap *centerSnapshot) ([]helperapi.AccessGrantRouteResult, error) {
	helper, ok := dp.cap.(*helperCapture)
	if !ok {
		reason := "capture_unsupported"
		if dp.cap == nil {
			reason = "capture_disabled"
		}
		return synthesizeVirtualResults(snap.accessGrants, reason), nil
	}
	ctx, cancel := context.WithTimeout(s.ctx, helperCallTimeout)
	defer cancel()
	results, err := helper.updateAccessGrantRoutes(ctx, accessGrantRoutePlans(snap.accessGrants))
	if err != nil {
		return nil, fmt.Errorf("engine: update access-grant routes: %w", err)
	}
	return results, nil
}

func (s *session) watchDataPlane(dp *dataPlane) {
	select {
	case err := <-dp.Fatal():
		select {
		case s.recover <- dataPlaneFailure{dp: dp, err: err}:
		case <-s.ctx.Done():
		}
	case <-dp.ctx.Done():
	case <-s.ctx.Done():
	}
}

func (s *session) stopDataPlane() {
	s.stateMu.Lock()
	dp := s.dp
	s.dp = nil
	s.stateMu.Unlock()
	if dp != nil {
		dp.Stop()
	}
}

func (s *session) publish(snap *centerSnapshot) {
	s.stateMu.RLock()
	captureState := s.captureState
	results := append([]helperapi.AccessGrantRouteResult(nil), s.accessGrantResults...)
	s.stateMu.RUnlock()
	s.e.mu.Lock()
	s.e.vip = snap.vip
	s.e.routes = snap.routeViews()
	s.e.accessGrants = overlayAccessGrantViews(snap.accessGrantViews(), results)
	s.e.gateways = snap.gatewayViews()
	if len(snap.endpoints) == 0 {
		s.e.gatewayStates = nil
	} else if len(s.e.gatewayStates) > 0 {
		keep := make(map[string]struct{}, len(snap.endpoints))
		for _, ep := range snap.endpoints {
			keep[ep.ID.String()] = struct{}{}
		}
		for id := range s.e.gatewayStates {
			if _, ok := keep[id]; !ok {
				delete(s.e.gatewayStates, id)
			}
		}
	}
	s.e.relayNames = snap.relayNamesByAddr()
	s.e.activeRelayName = s.e.relayNames[s.e.activeRelay]
	s.e.revision = snap.revision
	s.e.captureState = captureState
	s.e.state = StateOnline
	s.e.lastErr = ""
	s.e.policyRevision = snap.revision
	s.e.mu.Unlock()
	s.e.emitEvent("status.changed", s.e.Status())
}

func (s *session) onRelay(gateway peer.ID, relay string) {
	s.e.mu.Lock()
	s.e.activeRelay = relay
	s.e.activeRelayName = s.e.relayNames[relay]
	s.e.mu.Unlock()
	s.e.emitEvent("status.changed", s.e.Status())
}

func (s *session) startLoops() {
	s.loops.Add(3)
	go func() { defer s.loops.Done(); s.heartbeatLoop() }()
	go func() { defer s.loops.Done(); s.syncLoop() }()
	go func() { defer s.loops.Done(); s.refreshLoop() }()
}

func (s *session) snapshot() *centerSnapshot {
	s.stateMu.RLock()
	defer s.stateMu.RUnlock()
	return s.current
}

func (s *session) renewInterval() time.Duration {
	s.stateMu.RLock()
	defer s.stateMu.RUnlock()
	if s.renew > 0 {
		return heartbeatInterval(uint32(s.renew / time.Second))
	}
	return 15 * time.Second
}

func heartbeatInterval(seconds uint32) time.Duration {
	if seconds == 0 {
		seconds = 30
	}
	d := time.Duration(seconds) * time.Second / 2
	if d < 500*time.Millisecond {
		return 500 * time.Millisecond
	}
	return d
}

func (s *session) join(ctx context.Context) (*centerSnapshot, error) {
	s.stateMu.Lock()
	s.rejoinActive = true
	s.stateMu.Unlock()
	defer func() {
		s.stateMu.Lock()
		s.rejoinActive = false
		s.stateMu.Unlock()
	}()
	auth, err := s.e.auth(devicecred.ActionOverlayJoin)
	if err != nil {
		return nil, err
	}
	resp, err := s.overlay.Join(ctx, &proto.OverlayJoinRequest{
		Auth: auth, Platform: platformName(), AppVersion: version.Version,
	})
	if err != nil {
		return nil, fmt.Errorf("overlay join: %w", err)
	}
	if err := s.e.verifyCenterCredential(resp.GetCenterPublicKey()); err != nil {
		return nil, err
	}
	snap, err := buildSnapshot(resp.GetVirtualIp(), resp.GetRoutes(), resp.GetGateways(), resp.GetAccessGrants(),
		resp.GetPolicyRevision(), time.Duration(resp.GetRenewIntervalSec())*time.Second)
	if err != nil {
		return nil, err
	}
	if err := applySessionState(snap, resp.GetSessionTag(), resp.GetSessionAuthorizations()); err != nil {
		return nil, err
	}
	snap.relayNames = relayNamesFromProto(resp.GetRelays())
	s.stateMu.Lock()
	s.tagEpoch++
	snap.tagEpoch = s.tagEpoch
	s.stateMu.Unlock()
	return snap, nil
}

func (s *session) fetchSync(ctx context.Context, renew time.Duration) (*centerSnapshot, error) {
	cur := s.snapshot()
	rev := uint64(0)
	req := sessionRequest{}
	var sessionTag []byte
	if cur != nil {
		rev = cur.revision
		req = sessionRequest{tag: cur.sessionTag, epoch: cur.tagEpoch}
		sessionTag = append([]byte(nil), cur.sessionTag[:]...)
	}
	auth, err := s.e.auth(devicecred.ActionOverlaySync)
	if err != nil {
		return nil, err
	}
	resp, err := s.overlay.Sync(ctx, &proto.OverlaySyncRequest{
		Auth: auth, SinceRevision: rev, SessionTag: sessionTag,
	})
	if err != nil {
		if s.staleSupersede(err, req) {
			return nil, errStaleSessionSupersede
		}
		return nil, fmt.Errorf("overlay sync: %w", err)
	}
	if err := s.e.verifyCenterCredential(resp.GetCenterPublicKey()); err != nil {
		return nil, err
	}
	snap, err := buildSnapshot(resp.GetVirtualIp(), resp.GetRoutes(), resp.GetGateways(), resp.GetAccessGrants(),
		resp.GetPolicyRevision(), renew)
	if err != nil {
		return nil, err
	}
	if err := applySessionState(snap, resp.GetSessionTag(), resp.GetSessionAuthorizations()); err != nil {
		return nil, err
	}
	snap.tagEpoch = req.epoch
	snap.relayNames = relayNamesFromProto(resp.GetRelays())
	return snap, nil
}

func (s *session) sendUpdate(snap *centerSnapshot) bool {
	select {
	case s.updates <- snap:
		return true
	case <-s.ctx.Done():
		return false
	}
}

func (s *session) heartbeatLoop() {
	interval := s.renewInterval()
	failing := false
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-time.After(interval):
		}
		cur := s.snapshot()
		revision := uint64(0)
		req := sessionRequest{}
		var gwID []byte
		var sessionTag []byte
		relay := ""
		if cur != nil {
			revision = cur.revision
			req = sessionRequest{tag: cur.sessionTag, epoch: cur.tagEpoch}
			sessionTag = append([]byte(nil), cur.sessionTag[:]...)
			if id, r := cur.primaryGateway(); id != "" {
				gwID = []byte(id)
				relay = r
			}
		}
		auth, err := s.e.auth(devicecred.ActionOverlayHeartbeat)
		if err != nil {
			s.reportFatal(StateError, err.Error())
			return
		}
		ctx, cancel := context.WithTimeout(s.ctx, heartbeatCallTimeout)
		resp, err := s.overlay.Heartbeat(ctx, &proto.OverlayHeartbeatRequest{
			Auth: auth, PolicyRevision: revision, GatewayPeerId: gwID, Relay: relay,
			SessionTag: sessionTag,
		})
		cancel()
		if err != nil {
			if s.staleSupersede(err, req) {
				continue
			}
			code := overlayCode(err)
			switch code {
			case proto.OverlayError_CODE_SESSION_SUPERSEDED:
				s.reportFatalCode(StateUnauthorized, "session_superseded", overlayMessage(err))
				return
			case proto.OverlayError_CODE_LEASE_EXPIRED:
				s.log.Warn("overlay lease expired; re-joining")
				if rerr := s.rejoin(); rerr != nil {
					if fatal, state, msg := classifyFatal(rerr); fatal {
						s.reportFatalCode(state, fatalErrorCode(rerr), msg)
						return
					}
					s.log.Warn("overlay re-join failed", "err", rerr)
					failing = true
				} else {
					s.log.Info("overlay re-joined after lease expiry")
					failing = false
				}
			case proto.OverlayError_CODE_CREDENTIAL_EXPIRED:
				s.reportFatal(StateUnauthorized, "device credential expired; bind again")
				return
			case proto.OverlayError_CODE_UNAUTHENTICATED, proto.OverlayError_CODE_DEVICE_REVOKED,
				proto.OverlayError_CODE_NETWORK_FORBIDDEN:
				msg := overlayMessage(err)
				s.reportFatal(StateUnauthorized, msg)
				return
			default:
				if !failing {
					s.log.Warn("overlay heartbeat failed", "err", err)
					failing = true
				}
			}
			continue
		}
		hb := resp
		if err := s.refreshSessionAuthorizations(hb.GetSessionTag(), hb.GetSessionAuthorizations()); err != nil {
			s.reportFatal(StateError, err.Error())
			return
		}
		if renew := hb.GetRenewIntervalSec(); renew > 0 {
			interval = heartbeatInterval(renew)
		}
		if failing {
			s.log.Info("overlay heartbeat recovered")
			failing = false
		}
		if hb.GetPolicyRevision() > revision {
			snap, serr := s.fetchSync(s.ctx, s.renewInterval())
			if serr != nil {
				if errors.Is(serr, errStaleSessionSupersede) {
					continue
				}
				if fatal, state, msg := classifyFatal(serr); fatal {
					s.reportFatalCode(state, fatalErrorCode(serr), msg)
					return
				}
				s.log.Warn("overlay sync after revision change failed", "err", serr)
				continue
			}
			if !s.sendUpdate(snap) {
				return
			}
		}
	}
}

func (s *session) rejoin() error {
	ctx, cancel := context.WithTimeout(s.ctx, heartbeatCallTimeout)
	defer cancel()
	snap, err := s.join(ctx)
	if err != nil {
		return err
	}
	if !s.sendUpdate(snap) {
		return s.ctx.Err()
	}
	return nil
}

func (s *session) syncLoop() {
	t := time.NewTicker(syncInterval)
	defer t.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-t.C:
			snap, err := s.fetchSync(s.ctx, s.renewInterval())
			if err != nil {
				if errors.Is(err, errStaleSessionSupersede) {
					continue
				}
				if fatal, state, msg := classifyFatal(err); fatal {
					s.reportFatalCode(state, fatalErrorCode(err), msg)
					return
				}
				s.log.Warn("periodic overlay sync failed", "err", err)
				continue
			}
			if !s.sendUpdate(snap) {
				return
			}
		}
	}
}

func (s *session) refreshLoop() {
	t := time.NewTicker(refreshCheckInterval)
	defer t.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-t.C:
			if !s.e.credentialNeedsRefresh(refreshLead) {
				continue
			}
			if err := s.e.refreshCredential(s.ctx); err != nil {
				if fatal, state, msg := classifyFatal(err); fatal {
					s.reportFatalCode(state, fatalErrorCode(err), msg)
					return
				}
				s.log.Warn("device credential refresh failed", "err", err)
			}
		}
	}
}

func classifyFatal(err error) (fatal bool, state, message string) {
	var ce *center.Error
	if errors.As(err, &ce) {
		switch ce.Code {
		case "CODE_CREDENTIAL_EXPIRED", "CODE_DEVICE_REVOKED", "CODE_UNAUTHORIZED":
			_, msg := mapCenterError(err)
			return true, StateUnauthorized, msg
		}
	}
	code := overlayCode(err)
	switch code {
	case proto.OverlayError_CODE_UNAUTHENTICATED, proto.OverlayError_CODE_DEVICE_REVOKED,
		proto.OverlayError_CODE_NETWORK_FORBIDDEN, proto.OverlayError_CODE_CREDENTIAL_EXPIRED,
		proto.OverlayError_CODE_SESSION_SUPERSEDED:
		return true, StateUnauthorized, overlayMessage(err)
	case proto.OverlayError_CODE_INVALID_REQUEST, proto.OverlayError_CODE_PROTOCOL_MISMATCH,
		proto.OverlayError_CODE_NO_CAPACITY:
		return true, StateError, overlayMessage(err)
	}
	return false, "", ""
}

func fatalErrorCode(err error) string {
	if overlayCode(err) == proto.OverlayError_CODE_SESSION_SUPERSEDED {
		return "session_superseded"
	}
	return ""
}

func overlayCode(err error) proto.OverlayError_Code {
	var pe *overlayclient.ProtocolError
	if errors.As(err, &pe) {
		return pe.Code
	}
	return proto.OverlayError_CODE_UNSPECIFIED
}

func overlayMessage(err error) string {
	var pe *overlayclient.ProtocolError
	if errors.As(err, &pe) {
		return pe.Message
	}
	return err.Error()
}

func buildSnapshot(vipStr string, routes []*proto.OverlayRoute, gateways []*proto.OverlayGatewayEndpoint,
	accessGrants []*proto.OverlayAccessGrant, revision uint64, renew time.Duration) (*centerSnapshot, error) {
	vip, err := netip.ParseAddr(vipStr)
	if err != nil || !vip.Is4() {
		return nil, fmt.Errorf("engine: center virtual IP %q is not IPv4", vipStr)
	}
	fallback := make(map[peer.ID]*proto.OverlayGatewayEndpoint, len(gateways))
	for _, gw := range gateways {
		if gw == nil || len(gw.GetPeerId()) == 0 {
			continue
		}
		fallback[peer.ID(gw.GetPeerId())] = gw
	}

	snap := &centerSnapshot{vip: vip, revision: revision, renew: renew}
	if snap.renew <= 0 {
		snap.renew = 30 * time.Second
	}
	byPeer := make(map[peer.ID]*gatewayEndpoint)
	for _, route := range routes {
		if route == nil {
			continue
		}
		prefix, err := netip.ParsePrefix(route.GetVirtualPrefix())
		if err != nil || !prefix.Addr().Is4() {
			return nil, fmt.Errorf("engine: center route %q is not an IPv4 prefix", route.GetVirtualPrefix())
		}
		prefix = prefix.Masked()
		for _, existing := range snap.routes {
			if prefix.Overlaps(existing.Prefix) {
				return nil, fmt.Errorf("engine: overlay routes %s and %s overlap", prefix, existing.Prefix)
			}
		}
		var chosen *gatewayEndpoint
		for _, cand := range route.GetCandidates() {
			if cand == nil || len(cand.GetPeerId()) == 0 || !cand.GetOverlayEnabled() {
				continue
			}
			if mode := cand.GetForwardMode(); mode != "" && mode != "nat" {
				return nil, fmt.Errorf("engine: gateway %s uses unsupported forward mode %q", peer.ID(cand.GetPeerId()), mode)
			}
			gwID := peer.ID(cand.GetPeerId())
			relayAddrs := append([]string(nil), cand.GetRelayAddrs()...)
			if len(relayAddrs) == 0 {
				if fb := fallback[gwID]; fb != nil {
					relayAddrs = append(relayAddrs, fb.GetRelayAddrs()...)
				}
			}
			if len(relayAddrs) == 0 {
				continue
			}
			candidates, err := relaysel.Build(gwID, relayAddrs)
			if err != nil {
				return nil, fmt.Errorf("engine: gateway %s relay addresses: %w", gwID, err)
			}
			displayName := cand.GetDisplayName()
			if displayName == "" {
				if fb := fallback[gwID]; fb != nil {
					displayName = fb.GetDisplayName()
				}
			}
			ep := byPeer[gwID]
			if ep == nil {
				ep = &gatewayEndpoint{
					ID: gwID, DisplayName: displayName,
					NetworkUID: route.GetNetworkUid(), Region: cand.GetRegion(),
					ForwardMode: "nat",
				}
				if mode := cand.GetForwardMode(); mode != "" {
					ep.ForwardMode = mode
				}
				byPeer[gwID] = ep
			} else if ep.DisplayName == "" {
				ep.DisplayName = displayName
			}
			mergeRelays(ep, relayAddrs, candidates)
			chosen = ep
			break
		}
		if chosen == nil {
			return nil, fmt.Errorf("engine: route %s has no relay-only gateway candidate", prefix)
		}
		snap.routes = append(snap.routes, routeEntry{
			Prefix: prefix, NetworkUID: route.GetNetworkUid(), Gateway: chosen.ID,
		})
	}
	for _, ep := range byPeer {
		snap.endpoints = append(snap.endpoints, *ep)
	}
	sort.Slice(snap.endpoints, func(i, j int) bool {
		return snap.endpoints[i].ID.String() < snap.endpoints[j].ID.String()
	})
	snap.accessGrants = buildAccessGrantViews(accessGrants, snap.routes)
	return snap, nil
}

// buildAccessGrantViews keeps only named access-grant metadata that belongs to
// an authorized route. Malformed entries are ignored rather than failing the
// whole overlay session. Center recommendations are validated again here; a
// real address is used only when its owner matches the route carrying the
// virtual address and no duplicate real /32 is visible to this device.
func buildAccessGrantViews(raw []*proto.OverlayAccessGrant, routes []routeEntry) []AccessGrantView {
	type candidate struct {
		view      AccessGrantView
		real      netip.Addr
		hasReal   bool
		recommend bool
	}
	candidates := make([]candidate, 0, len(raw))
	realCounts := make(map[netip.Addr]int, len(raw))
	seen := make(map[accessGrantAccessKey]struct{}, len(raw))
	seenVirtual := make(map[netip.Addr]struct{}, len(raw))
	for _, grant := range raw {
		if grant == nil || grant.GetNetworkUid() == 0 || grant.GetId() == 0 {
			continue
		}
		key := accessGrantAccessKey{networkUID: grant.GetNetworkUid(), id: grant.GetId()}
		if _, exists := seen[key]; exists {
			continue
		}
		addr, err := netip.ParseAddr(strings.TrimSpace(grant.GetVirtualAddress()))
		if err != nil || !addr.Is4() {
			continue
		}
		addr = addr.Unmap()
		if _, exists := seenVirtual[addr]; exists {
			continue
		}
		var route *routeEntry
		for i := range routes {
			if routes[i].NetworkUID == grant.GetNetworkUid() && routes[i].Prefix.Contains(addr) {
				route = &routes[i]
				break
			}
		}
		if route == nil {
			continue
		}
		owner := route.Gateway
		if rawOwner := grant.GetGatewayPeerId(); len(rawOwner) > 0 {
			decoded := peer.ID(rawOwner)
			if err := decoded.Validate(); err != nil || decoded != route.Gateway {
				continue
			}
			owner = decoded
		}
		name := strings.TrimSpace(grant.GetName())
		if name == "" {
			name = fmt.Sprintf("Accessible resource #%d", grant.GetId())
		}
		view := AccessGrantView{
			ID: grant.GetId(), Name: name, VirtualAddress: addr.String(),
			NetworkUID: grant.GetNetworkUid(), GatewayPeer: owner.String(),
			Region: grant.GetRegion(), Conflict: grant.GetConflict(),
			Reason:     strings.TrimSpace(grant.GetUnavailableReason()),
			RouteState: "pending",
		}
		item := candidate{view: view, recommend: grant.GetAccessMode() == helperapi.AccessModeReal}
		if rawReal := strings.TrimSpace(grant.GetRealAddress()); rawReal != "" {
			realAddr, err := netip.ParseAddr(rawReal)
			if err == nil && realAddr.Is4() {
				item.real, item.hasReal = realAddr.Unmap(), true
				realCounts[item.real]++
			}
		}
		if item.recommend && !item.hasReal {
			item.recommend = false
		}
		candidates = append(candidates, item)
		seen[key] = struct{}{}
		seenVirtual[addr] = struct{}{}
	}
	out := make([]AccessGrantView, 0, len(candidates))
	for _, item := range candidates {
		view := item.view
		if item.hasReal && realCounts[item.real] > 1 {
			view.Conflict = true
		}
		if item.recommend && !view.Conflict && view.Reason == "" {
			view.AccessMode = helperapi.AccessModeReal
			view.AccessAddress = item.real.String()
			view.RealAddress = item.real.String()
		} else {
			view.AccessMode = helperapi.AccessModeVirtual
			view.AccessAddress = view.VirtualAddress
			if item.hasReal {
				view.RealAddress = item.real.String()
			}
		}
		out = append(out, view)
	}
	return out
}

func mergeRelays(ep *gatewayEndpoint, relayAddrs []string, candidates []relaysel.Candidate) {
	seenRelay := make(map[string]struct{}, len(ep.RelayAddrs))
	for _, raw := range ep.RelayAddrs {
		seenRelay[raw] = struct{}{}
	}
	for _, raw := range relayAddrs {
		if _, ok := seenRelay[raw]; ok {
			continue
		}
		seenRelay[raw] = struct{}{}
		ep.RelayAddrs = append(ep.RelayAddrs, raw)
	}
	seenCircuit := make(map[string]struct{}, len(ep.Candidates))
	for _, c := range ep.Candidates {
		seenCircuit[c.Circuit] = struct{}{}
	}
	for _, c := range candidates {
		if _, ok := seenCircuit[c.Circuit]; ok {
			continue
		}
		seenCircuit[c.Circuit] = struct{}{}
		ep.Candidates = append(ep.Candidates, c)
	}
}

// orderEndpoints probes relay RTTs and orders candidates nearest-first. Probes
// run concurrently and are advisory: failures stay last.
func (s *session) orderEndpoints(snap *centerSnapshot) {
	for i := range snap.endpoints {
		ep := &snap.endpoints[i]
		if len(ep.Candidates) < 2 {
			continue
		}
		type probe struct {
			idx int
			rtt time.Duration
			ok  bool
		}
		results := make(chan probe, len(ep.Candidates))
		for idx, cand := range ep.Candidates {
			go func(idx int, cand relaysel.Candidate) {
				ctx, cancel := context.WithTimeout(s.ctx, 2*time.Second)
				defer cancel()
				if err := s.tr.Host().Connect(ctx, cand.RelayInfo); err != nil {
					results <- probe{idx: idx}
					return
				}
				rtt, err := s.tr.Ping(ctx, cand.RelayInfo.ID, 1500*time.Millisecond)
				results <- probe{idx: idx, rtt: rtt, ok: err == nil}
			}(idx, cand)
		}
		probes := make([]probe, len(ep.Candidates))
		for range ep.Candidates {
			p := <-results
			probes[p.idx] = p
		}
		sort.SliceStable(probes, func(i, j int) bool {
			if probes[i].ok != probes[j].ok {
				return probes[i].ok
			}
			if probes[i].ok && probes[i].rtt != probes[j].rtt {
				return probes[i].rtt < probes[j].rtt
			}
			return probes[i].idx < probes[j].idx
		})
		ordered := make([]relaysel.Candidate, 0, len(ep.Candidates))
		for _, p := range probes {
			ordered = append(ordered, ep.Candidates[p.idx])
		}
		ep.Candidates = ordered
	}
}

func sameCaptureTopology(a, b *centerSnapshot) bool {
	if a == nil || b == nil || a.vip != b.vip || len(a.routes) != len(b.routes) {
		return false
	}
	for i := range a.routes {
		if a.routes[i].Prefix != b.routes[i].Prefix {
			return false
		}
	}
	return true
}

func sameDataTopology(a, b *centerSnapshot) bool {
	if a == nil || b == nil || a.vip != b.vip {
		return false
	}
	if len(a.routes) != len(b.routes) || len(a.endpoints) != len(b.endpoints) {
		return false
	}
	for i := range a.routes {
		if a.routes[i] != b.routes[i] {
			return false
		}
	}
	for i := range a.endpoints {
		x, y := a.endpoints[i], b.endpoints[i]
		if x.ID != y.ID || x.NetworkUID != y.NetworkUID || x.ForwardMode != y.ForwardMode ||
			len(x.RelayAddrs) != len(y.RelayAddrs) || len(x.Candidates) != len(y.Candidates) {
			return false
		}
		for j := range x.RelayAddrs {
			if x.RelayAddrs[j] != y.RelayAddrs[j] {
				return false
			}
		}
		for j := range x.Candidates {
			if x.Candidates[j].Circuit != y.Candidates[j].Circuit {
				return false
			}
		}
	}
	return true
}

func snapshotEqual(a, b *centerSnapshot) bool {
	return sameDataTopology(a, b) && sameAccessGrants(a, b) && sameSessionAuthorizations(a, b) &&
		a.revision == b.revision && a.renew == b.renew
}

func sameSessionAuthorizations(a, b *centerSnapshot) bool {
	if a == nil || b == nil || a.sessionTag != b.sessionTag ||
		len(a.sessionAuthorizations) != len(b.sessionAuthorizations) {
		return false
	}
	for gateway, left := range a.sessionAuthorizations {
		right := b.sessionAuthorizations[gateway]
		if right == nil || !protobuf.Equal(left, right) {
			return false
		}
	}
	return true
}

func sameAccessGrants(a, b *centerSnapshot) bool {
	if a == nil || b == nil || len(a.accessGrants) != len(b.accessGrants) {
		return false
	}
	for i := range a.accessGrants {
		if a.accessGrants[i] != b.accessGrants[i] {
			return false
		}
	}
	return true
}

// verifyCenterCredential verifies the center-signed device credential against
// the session's libp2p peer and pins the center public key for the session.
func (e *Engine) verifyCenterCredential(rawKey []byte) error {
	if len(rawKey) == 0 {
		return errors.New("engine: center did not provide its public key")
	}
	pub, err := crypto.UnmarshalPublicKey(rawKey)
	if err != nil {
		return fmt.Errorf("engine: invalid center public key: %w", err)
	}
	e.mu.Lock()
	cred, tr, stored := e.cred, e.tr, e.centerPub
	e.mu.Unlock()
	if cred == nil || tr == nil {
		return errors.New("engine: no credential for overlay verification")
	}
	if stored != nil && !stored.Equals(pub) {
		return errors.New("engine: center public key changed")
	}
	if err := devicecred.VerifyForPeer(pub, cred, tr.PeerID(), time.Now()); err != nil {
		return fmt.Errorf("engine: device credential verification failed: %w", err)
	}
	e.mu.Lock()
	e.centerPub = pub
	e.mu.Unlock()
	return nil
}

func (e *Engine) credentialNeedsRefresh(lead time.Duration) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.cred == nil {
		return false
	}
	return time.Until(time.Unix(e.cred.GetExpiresAt(), 0)) <= lead
}

func (e *Engine) refreshCredential(ctx context.Context) error {
	e.mu.Lock()
	cli, priv, cred, centerPub := e.center, e.priv, e.cred, e.centerPub
	e.mu.Unlock()
	if cli == nil || priv == nil || cred == nil {
		return errors.New("engine: no active credential")
	}
	resp, err := cli.Refresh(ctx, priv, cred)
	if err != nil {
		return err
	}
	if resp.GetCredential() == nil {
		return errors.New("engine: center returned no refreshed credential")
	}
	if centerPub != nil {
		peerID, err := transportPeerID(priv)
		if err != nil {
			return err
		}
		if err := devicecred.VerifyForPeer(centerPub, resp.GetCredential(), peerID, time.Now()); err != nil {
			return fmt.Errorf("engine: refreshed credential verification failed: %w", err)
		}
	}
	e.mu.Lock()
	e.cred = resp.GetCredential()
	e.nets = resp.GetNetworks()
	e.mu.Unlock()
	e.emitCredential(resp.GetCredential())
	e.emitEvent("device.changed", e.Status())
	return nil
}

func transportPeerID(priv crypto.PrivKey) (peer.ID, error) {
	return peer.IDFromPrivateKey(priv)
}
