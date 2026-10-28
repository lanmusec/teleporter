// Package overlayapi implements the center-side L3 overlay control plane.
//
// P0 keeps overlay bindings in memory: gateway real->virtual prefix mappings,
// stable client virtual IPs, revisioned route/ACL snapshots, leases and an
// audit buffer. Authentication is intentionally outside this package; the
// libp2p server passes an authenticated Identity to the controller.
package overlayapi

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	ma "github.com/multiformats/go-multiaddr"
	"google.golang.org/protobuf/proto"

	"github.com/lanmusec/teleporter/center/internal/overlay"
	protocol "github.com/lanmusec/teleporter/proto"
	"github.com/lanmusec/teleporter/shared/overlayacl"
)

// Identity is the authenticated subject of an overlay control request.
// Networks are the networks the device credential is allowed to use.
type Identity struct {
	DeviceID uint64
	UserID   uint64
	PeerID   peer.ID
	Networks []uint64
}

// Options configures the controller.
type Options struct {
	Pools           *overlay.Pools
	RenewInterval   time.Duration
	Now             func() time.Time
	CenterPublicKey []byte
	// ACL, when non-empty, is returned to clients (filtered by network and
	// device). When empty, a per-route allow rule is generated.
	ACL            []*protocol.OverlayAclRule
	MaxAuditEvents int
	// AccessGrantRealAccess enables real-address access grant recommendations and ACLs.
	// Nil defaults to true; false forces every access grant onto the virtual path.
	AccessGrantRealAccess *bool
	// Signer is the center Ed25519 identity key used for session authorizations.
	Signer crypto.PrivKey
}

// Error is a control-plane error with an OverlayError code.
type Error struct {
	Code    protocol.OverlayError_Code
	Message string
}

func (e *Error) Error() string {
	if e == nil {
		return ""
	}
	return e.Message
}

func newError(code protocol.OverlayError_Code, format string, args ...any) *Error {
	return &Error{Code: code, Message: fmt.Sprintf(format, args...)}
}

type gateway struct {
	networkUID           uint64
	peerID               peer.ID
	region               string
	addrs                []string
	relayAddrs           []string
	capabilities         []string
	overlayEnabled       bool
	forwardMode          string
	prefixes             map[netip.Prefix]netip.Prefix
	allowedRealAddresses []netip.Addr
	lastSeen             time.Time
}

type clientBinding struct {
	deviceID    uint64
	userID      uint64
	peerID      peer.ID
	virtualIP   netip.Addr
	networks    []uint64
	posture     *protocol.OverlayPosture
	platform    string
	appVersion  string
	lastGateway peer.ID
	lastRelay   string
	lastSeen    time.Time
}

// Controller owns the in-memory overlay control-plane state.
type Controller struct {
	mu sync.Mutex

	pools     *overlay.Pools
	renew     time.Duration
	now       func() time.Time
	centerKey []byte
	signer    crypto.PrivKey
	baseACL   []*protocol.OverlayAclRule
	nextACLID uint64
	maxAudit  int
	// accessGrantReal permits real-address access grant recommendations and ACLs.
	accessGrantReal bool

	accessGrants      map[uint64][]*accessGrant
	nextAccessGrantID uint64

	revision   uint64
	revisionCh chan struct{}
	gateways   map[uint64]map[peer.ID]*gateway
	clients    map[peer.ID]*clientBinding
	sessions   map[peer.ID]*sessionState
	audit      []*protocol.OverlayAuditEvent
}

// New creates a controller. Pools must already be constructed with the overlay
// address plan; persistence/rehydration is the caller's responsibility in P0.
func New(opts Options) (*Controller, error) {
	if opts.Pools == nil {
		return nil, errors.New("overlayapi: pools are required")
	}
	renew := opts.RenewInterval
	if renew <= 0 {
		renew = 30 * time.Second
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	maxAudit := opts.MaxAuditEvents
	if maxAudit <= 0 {
		maxAudit = 4096
	}
	accessGrantReal := true
	if opts.AccessGrantRealAccess != nil {
		accessGrantReal = *opts.AccessGrantRealAccess
	}
	acl := make([]*protocol.OverlayAclRule, 0, len(opts.ACL))
	for i, rule := range opts.ACL {
		if rule == nil {
			continue
		}
		clone := proto.Clone(rule).(*protocol.OverlayAclRule)
		if err := overlayacl.ValidateRule(clone); err != nil {
			return nil, fmt.Errorf("overlayapi: ACL rule %d: %w", i+1, err)
		}
		acl = append(acl, clone)
	}
	nextACLID := uint64(1)
	for _, rule := range acl {
		if rule.GetId() >= nextACLID {
			nextACLID = rule.GetId() + 1
		}
	}
	for _, rule := range acl {
		if rule.GetId() == 0 {
			rule.Id = nextACLID
			nextACLID++
		}
	}
	centerKey := slices.Clone(opts.CenterPublicKey)
	if opts.Signer != nil {
		if opts.Signer.Type() != crypto.Ed25519 {
			return nil, errors.New("overlayapi: signer must be Ed25519")
		}
		signerPub, err := crypto.MarshalPublicKey(opts.Signer.GetPublic())
		if err != nil {
			return nil, fmt.Errorf("overlayapi: marshal signer public key: %w", err)
		}
		if len(centerKey) > 0 && !bytes.Equal(centerKey, signerPub) {
			return nil, errors.New("overlayapi: center public key does not match signer")
		}
		centerKey = signerPub
	}
	return &Controller{
		pools:             opts.Pools,
		renew:             renew,
		now:               now,
		centerKey:         centerKey,
		signer:            opts.Signer,
		baseACL:           acl,
		nextACLID:         nextACLID,
		maxAudit:          maxAudit,
		accessGrantReal:   accessGrantReal,
		accessGrants:      make(map[uint64][]*accessGrant),
		nextAccessGrantID: 1,
		revision:          1,
		revisionCh:        make(chan struct{}),
		gateways:          make(map[uint64]map[peer.ID]*gateway),
		clients:           make(map[peer.ID]*clientBinding),
		sessions:          make(map[peer.ID]*sessionState),
	}, nil
}

// RegisterGateway registers or renews one gateway/site of a network. A network
// may have multiple gateways; their real prefixes may overlap across sites,
// while one gateway may not register overlapping prefixes itself. It is
// idempotent when the prefix set and metadata are unchanged.
func (c *Controller) RegisterGateway(remote peer.ID, req *protocol.OverlayGatewayRegisterRequest) (*protocol.OverlayGatewayRegisterResponse, *Error) {
	if remote == "" {
		return nil, newError(protocol.OverlayError_CODE_UNAUTHENTICATED, "missing remote peer")
	}
	if len(req.GetPeerId()) == 0 || !bytes.Equal(req.GetPeerId(), []byte(remote)) {
		return nil, newError(protocol.OverlayError_CODE_INVALID_REQUEST, "peer_id does not match the stream peer")
	}
	if req.GetNetworkUid() == 0 {
		return nil, newError(protocol.OverlayError_CODE_INVALID_REQUEST, "network_uid is required")
	}
	if !req.GetOverlayEnabled() {
		return nil, newError(protocol.OverlayError_CODE_INVALID_REQUEST, "overlay_enabled must be true")
	}
	if len(req.GetRelayAddrs()) == 0 {
		return nil, newError(protocol.OverlayError_CODE_INVALID_REQUEST, "at least one relay address is required")
	}
	if err := validateMultiaddrs("addrs", req.GetAddrs()); err != nil {
		return nil, err
	}
	if err := validateMultiaddrs("relay_addrs", req.GetRelayAddrs()); err != nil {
		return nil, err
	}
	reals, err := parseRealPrefixes(req.GetRealPrefixes())
	if err != nil {
		return nil, newError(protocol.OverlayError_CODE_INVALID_REQUEST, "%v", err)
	}
	if len(reals) == 0 {
		return nil, newError(protocol.OverlayError_CODE_INVALID_REQUEST, "at least one real prefix is required")
	}
	for _, real := range reals {
		if err := validateSiteRealPrefix(real); err != nil {
			return nil, newError(protocol.OverlayError_CODE_INVALID_REQUEST, "%v", err)
		}
		if real.Overlaps(c.pools.Overlay()) ||
			real.Overlaps(c.pools.Clients()) ||
			real.Overlaps(c.pools.Networks()) {
			return nil, newError(protocol.OverlayError_CODE_INVALID_REQUEST,
				"real prefix %s overlaps the center overlay pool %s", real, c.pools.Overlay())
		}
	}
	capabilities, err := normalizeCapabilities(req.GetCapabilities())
	if err != nil {
		return nil, newError(protocol.OverlayError_CODE_INVALID_REQUEST, "%v", err)
	}
	allowedRealAddresses, err := parseAllowedRealAddresses(req.GetAllowedRealAddresses(), reals)
	if err != nil {
		return nil, newError(protocol.OverlayError_CODE_INVALID_REQUEST, "%v", err)
	}
	forward := req.GetForwardMode()
	if forward == "" {
		forward = "nat"
	}
	if forward != "nat" {
		return nil, newError(protocol.OverlayError_CODE_INVALID_REQUEST, "unsupported forward_mode %q", forward)
	}

	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()

	networkUID := req.GetNetworkUid()
	byPeer := c.gateways[networkUID]
	if byPeer == nil {
		byPeer = make(map[peer.ID]*gateway)
	}
	gw := byPeer[remote]
	changed := false
	if gw == nil {
		gw = &gateway{
			networkUID: networkUID,
			peerID:     remote,
			prefixes:   make(map[netip.Prefix]netip.Prefix),
		}
		changed = true
	}

	// Allocate missing mappings before mutating gateway state so a pool error
	// can be rolled back cleanly.
	pending := make(map[netip.Prefix]netip.Prefix, len(reals))
	var allocated []netip.Prefix
	for _, real := range reals {
		if virtual, ok := gw.prefixes[real]; ok {
			pending[real] = virtual
			continue
		}
		virtual, err := c.pools.AllocateMappedPrefix(real)
		if err != nil {
			for _, segment := range allocated {
				_ = c.pools.ReleaseNetworkSegment(segment)
			}
			return nil, newError(protocol.OverlayError_CODE_NO_CAPACITY,
				"allocate virtual prefix for %s: %v", real, err)
		}
		pending[real] = virtual
		allocated = append(allocated, virtual)
		changed = true
	}
	for real, virtual := range gw.prefixes {
		if _, ok := pending[real]; !ok {
			_ = c.pools.ReleaseNetworkSegment(virtual)
			changed = true
		}
	}
	if gw.region != req.GetRegion() ||
		!slices.Equal(gw.addrs, req.GetAddrs()) ||
		!slices.Equal(gw.relayAddrs, req.GetRelayAddrs()) ||
		!slices.Equal(gw.capabilities, capabilities) ||
		!slices.Equal(gw.allowedRealAddresses, allowedRealAddresses) ||
		gw.overlayEnabled != true ||
		gw.forwardMode != forward {
		changed = true
	}
	gw.region = req.GetRegion()
	gw.addrs = slices.Clone(req.GetAddrs())
	gw.relayAddrs = slices.Clone(req.GetRelayAddrs())
	gw.capabilities = capabilities
	gw.overlayEnabled = true
	gw.forwardMode = forward
	gw.prefixes = pending
	gw.allowedRealAddresses = allowedRealAddresses
	gw.lastSeen = now
	byPeer[remote] = gw
	c.gateways[networkUID] = byPeer

	if changed {
		c.bumpRevisionLocked()
	}
	resp := &protocol.OverlayGatewayRegisterResponse{
		NetworkUid:       gw.networkUID,
		PolicyRevision:   c.revision,
		RenewIntervalSec: c.renewSeconds(),
		CenterPublicKey:  slices.Clone(c.centerKey),
	}
	for _, real := range sortedReals(gw.prefixes) {
		resp.Prefixes = append(resp.Prefixes, &protocol.OverlayPrefixMapping{
			RealPrefix:    real.String(),
			VirtualPrefix: gw.prefixes[real].String(),
		})
	}
	return resp, nil
}

// Join allocates (or reuses) a stable virtual IP for the authenticated device
// and returns a full route/ACL snapshot.
func (c *Controller) Join(identity Identity, req *protocol.OverlayJoinRequest) (*protocol.OverlayJoinResponse, *Error) {
	networks, authErr := authorizeNetworks(identity, req.GetNetworks())
	if authErr != nil {
		return nil, authErr
	}
	now := c.now()

	c.mu.Lock()
	defer c.mu.Unlock()

	binding := c.clients[identity.PeerID]
	changed := false
	if binding == nil {
		addr, err := c.pools.AllocateClient()
		if err != nil {
			return nil, newError(protocol.OverlayError_CODE_NO_CAPACITY, "allocate client virtual IP: %v", err)
		}
		binding = &clientBinding{
			deviceID:  identity.DeviceID,
			userID:    identity.UserID,
			peerID:    identity.PeerID,
			virtualIP: addr,
		}
		c.clients[identity.PeerID] = binding
		changed = true
	} else {
		if binding.deviceID != identity.DeviceID || binding.userID != identity.UserID {
			// Last join wins: release any session still using this peer id.
			delete(c.sessions, identity.PeerID)
			binding.deviceID = identity.DeviceID
			binding.userID = identity.UserID
			changed = true
		}
	}
	if !slices.Equal(binding.networks, networks) {
		binding.networks = networks
		changed = true
	}
	if posture := req.GetPosture(); posture != nil {
		binding.posture = proto.Clone(posture).(*protocol.OverlayPosture)
	} else {
		binding.posture = nil
	}
	binding.platform = req.GetPlatform()
	binding.appVersion = req.GetAppVersion()
	binding.lastSeen = now
	session, sErr := c.newSessionLocked(binding, now)
	if sErr != nil {
		return nil, sErr
	}
	if changed {
		c.bumpRevisionLocked()
	}
	auths, aErr := c.sessionAuthorizationsLocked(session, binding, now)
	if aErr != nil {
		delete(c.sessions, identity.PeerID)
		return nil, aErr
	}
	resp := c.snapshotLocked(binding)
	resp.SessionTag = slices.Clone(session.tag[:])
	resp.SessionAuthorizations = auths
	return resp, nil
}

// Sync returns a full snapshot (P0 ignores since_revision; the revision is
// stable when nothing changed, so clients can detect no-op syncs).
func (c *Controller) Sync(identity Identity, req *protocol.OverlaySyncRequest) (*protocol.OverlaySyncResponse, *Error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	session, err := c.requireSessionLocked(identity, req.GetSessionTag(), now)
	if err != nil {
		return nil, err
	}
	binding := c.clients[identity.PeerID]
	networks := intersectNetworks(binding.networks, identity.Networks)
	if !slices.Equal(binding.networks, networks) {
		binding.networks = networks
		c.bumpRevisionLocked()
	}
	binding.lastSeen = now
	auths, aErr := c.sessionAuthorizationsLocked(session, binding, now)
	if aErr != nil {
		return nil, aErr
	}
	snapshot := c.snapshotLocked(binding)
	return &protocol.OverlaySyncResponse{
		VirtualIp:             snapshot.VirtualIp,
		Routes:                snapshot.Routes,
		Gateways:              snapshot.Gateways,
		Dns:                   snapshot.Dns,
		PolicyRevision:        snapshot.PolicyRevision,
		CenterPublicKey:       snapshot.CenterPublicKey,
		AccessGrants:          snapshot.AccessGrants,
		SessionTag:            slices.Clone(session.tag[:]),
		SessionAuthorizations: auths,
	}, nil
}

// Heartbeat renews the client lease and reports the current revision.
func (c *Controller) Heartbeat(identity Identity, req *protocol.OverlayHeartbeatRequest) (*protocol.OverlayHeartbeatResponse, *Error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	session, err := c.requireSessionLocked(identity, req.GetSessionTag(), now)
	if err != nil {
		return nil, err
	}
	binding := c.clients[identity.PeerID]
	networks := intersectNetworks(binding.networks, identity.Networks)
	if !slices.Equal(binding.networks, networks) {
		binding.networks = networks
		c.bumpRevisionLocked()
		if len(networks) == 0 {
			_ = c.pools.ReleaseClient(binding.virtualIP)
			delete(c.clients, identity.PeerID)
			delete(c.sessions, identity.PeerID)
			return nil, newError(protocol.OverlayError_CODE_NETWORK_FORBIDDEN,
				"device has no authorized overlay networks")
		}
	}
	binding.lastSeen = now
	if gatewayID := req.GetGatewayPeerId(); len(gatewayID) > 0 {
		binding.lastGateway = peer.ID(gatewayID)
	}
	if relay := req.GetRelay(); relay != "" {
		binding.lastRelay = relay
	}
	auths, aErr := c.sessionAuthorizationsLocked(session, binding, now)
	if aErr != nil {
		return nil, aErr
	}
	return &protocol.OverlayHeartbeatResponse{
		PolicyRevision:        c.revision,
		RenewIntervalSec:      c.renewSeconds(),
		SessionTag:            slices.Clone(session.tag[:]),
		SessionAuthorizations: auths,
	}, nil
}

// Audit accepts client audit events after checking device/network ownership.
func (c *Controller) Audit(identity Identity, req *protocol.OverlayAuditRequest) (*protocol.OverlayAuditResponse, *Error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	binding := c.clients[identity.PeerID]
	if binding == nil {
		return nil, newError(protocol.OverlayError_CODE_UNAUTHENTICATED, "overlay join required")
	}
	var accepted uint32
	for _, event := range req.GetEvents() {
		if event == nil {
			continue
		}
		if deviceID := event.GetDeviceId(); deviceID != 0 && deviceID != identity.DeviceID {
			continue
		}
		if networkUID := event.GetNetworkUid(); networkUID != 0 &&
			!slices.Contains(binding.networks, networkUID) {
			continue
		}
		event = proto.Clone(event).(*protocol.OverlayAuditEvent)
		if event.DeviceId == 0 {
			event.DeviceId = identity.DeviceID
		}
		c.audit = append(c.audit, event)
		accepted++
	}
	if len(c.audit) > c.maxAudit {
		c.audit = c.audit[len(c.audit)-c.maxAudit:]
	}
	return &protocol.OverlayAuditResponse{Accepted: accepted}, nil
}

// ReleaseDevice drops every binding for a device and frees its virtual IP. It is
// called on revocation/expiry by the control-plane owner. Bindings are keyed by
// peer ID, so the device ID is looked up across the binding values.
func (c *Controller) ReleaseDevice(deviceID uint64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	released := false
	for pid, binding := range c.clients {
		if binding.deviceID != deviceID {
			continue
		}
		_ = c.pools.ReleaseClient(binding.virtualIP)
		delete(c.clients, pid)
		delete(c.sessions, pid)
		released = true
	}
	if released {
		c.bumpRevisionLocked()
	}
	return released
}

// RemoveNetworkBindings removes networkUID from the given devices' overlay
// bindings. A device with no remaining networks loses its VIP. It returns the
// affected device IDs and the new revision.
func (c *Controller) RemoveNetworkBindings(networkUID uint64, deviceIDs []uint64) ([]uint64, uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if networkUID == 0 || len(deviceIDs) == 0 {
		return nil, c.revision
	}
	deviceSet := make(map[uint64]struct{}, len(deviceIDs))
	for _, deviceID := range deviceIDs {
		if deviceID != 0 {
			deviceSet[deviceID] = struct{}{}
		}
	}
	peerIDs := make([]peer.ID, 0, len(deviceSet))
	for pid, binding := range c.clients {
		if _, ok := deviceSet[binding.deviceID]; ok {
			peerIDs = append(peerIDs, pid)
		}
	}
	var affected []uint64
	for _, pid := range peerIDs {
		binding := c.clients[pid]
		if binding == nil || !slices.Contains(binding.networks, networkUID) {
			continue
		}
		next := make([]uint64, 0, len(binding.networks))
		for _, network := range binding.networks {
			if network != networkUID {
				next = append(next, network)
			}
		}
		binding.networks = next
		if len(next) == 0 {
			_ = c.pools.ReleaseClient(binding.virtualIP)
			delete(c.clients, pid)
			delete(c.sessions, pid)
		}
		affected = append(affected, binding.deviceID)
	}
	if len(affected) > 0 {
		c.bumpRevisionLocked()
	}
	sort.Slice(affected, func(i, j int) bool { return affected[i] < affected[j] })
	return affected, c.revision
}

// RemoveNetwork drops all of a network's gateway mappings (freeing their
// virtual segments) and removes the network from every client binding. Clients
// left without any network lose their VIP. Returns affected client count,
// whether at least one gateway was removed, and the revision.
func (c *Controller) RemoveNetwork(networkUID uint64) (int, bool, uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if networkUID == 0 {
		return 0, false, c.revision
	}
	gatewayRemoved := false
	for _, gw := range c.gateways[networkUID] {
		for _, virtual := range gw.prefixes {
			_ = c.pools.ReleaseNetworkSegment(virtual)
		}
		gatewayRemoved = true
	}
	if gatewayRemoved {
		delete(c.gateways, networkUID)
	}
	affected := 0
	for pid, binding := range c.clients {
		if !slices.Contains(binding.networks, networkUID) {
			continue
		}
		next := make([]uint64, 0, len(binding.networks))
		for _, network := range binding.networks {
			if network != networkUID {
				next = append(next, network)
			}
		}
		binding.networks = next
		affected++
		if len(next) == 0 {
			_ = c.pools.ReleaseClient(binding.virtualIP)
			delete(c.clients, pid)
			delete(c.sessions, pid)
		}
	}
	if gatewayRemoved || affected > 0 {
		c.bumpRevisionLocked()
	}
	return affected, gatewayRemoved, c.revision
}

// RemoveGateway removes one site from networkUID when its peer matches,
// releasing only that site's virtual segments. Other sites in the network stay
// registered. Access grants owned by the removed site remain configured but have no
// mapping until the site registers again.
func (c *Controller) RemoveGateway(networkUID uint64, peerID string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	byPeer := c.gateways[networkUID]
	var gw *gateway
	for candidate, entry := range byPeer {
		if candidate.String() == peerID || string(candidate) == peerID {
			gw = entry
			break
		}
	}
	if gw == nil {
		return false
	}
	c.removeGatewayLocked(networkUID, gw)
	c.bumpRevisionLocked()
	return true
}

// ExpiredGateway identifies one site removed by ExpireGateways.
type ExpiredGateway struct {
	NetworkUID uint64
	PeerID     peer.ID
}

// ExpireGateways removes sites whose last register/sync is before the cutoff,
// releasing their virtual segments. Access grants owned by an expired site stay
// configured but become unavailable until the site registers again. All
// removals share one revision bump so gateways and clients observe a single
// consistent site-table change.
func (c *Controller) ExpireGateways(before time.Time) []ExpiredGateway {
	c.mu.Lock()
	defer c.mu.Unlock()
	var expired []ExpiredGateway
	for networkUID, byPeer := range c.gateways {
		for peerID, gw := range byPeer {
			if !gw.lastSeen.Before(before) {
				continue
			}
			c.removeGatewayLocked(networkUID, gw)
			expired = append(expired, ExpiredGateway{NetworkUID: networkUID, PeerID: peerID})
		}
	}
	if len(expired) > 0 {
		c.bumpRevisionLocked()
		sort.Slice(expired, func(i, j int) bool {
			if expired[i].NetworkUID != expired[j].NetworkUID {
				return expired[i].NetworkUID < expired[j].NetworkUID
			}
			return expired[i].PeerID.String() < expired[j].PeerID.String()
		})
	}
	return expired
}

// removeGatewayLocked releases one site's virtual segments and removes it from
// its network. Callers must hold c.mu and decide whether to bump the revision.
func (c *Controller) removeGatewayLocked(networkUID uint64, gw *gateway) {
	byPeer := c.gateways[networkUID]
	if gw == nil || byPeer == nil {
		return
	}
	for _, virtual := range gw.prefixes {
		_ = c.pools.ReleaseNetworkSegment(virtual)
	}
	delete(byPeer, gw.peerID)
	if len(byPeer) == 0 {
		delete(c.gateways, networkUID)
	}
}

// bumpRevisionLocked increments the revision and wakes gateway sync waiters.
// Callers must hold c.mu.
func (c *Controller) bumpRevisionLocked() {
	c.revision++
	c.notifyRevisionLocked()
}

func (c *Controller) notifyRevisionLocked() {
	if c.revisionCh != nil {
		close(c.revisionCh)
	}
	c.revisionCh = make(chan struct{})
}

// WaitForRevision blocks until the overlay revision is greater than since or
// ctx expires. Gateways use it for near-real-time sync without fixed polling.
func (c *Controller) WaitForRevision(ctx context.Context, since uint64) uint64 {
	for {
		c.mu.Lock()
		if c.revision > since {
			revision := c.revision
			c.mu.Unlock()
			return revision
		}
		now := c.now()
		next, hasTransition := c.nextACLTransitionLocked(now)
		if c.revisionCh == nil {
			c.revisionCh = make(chan struct{})
		}
		changed := c.revisionCh
		var timer *time.Timer
		var transition <-chan time.Time
		if hasTransition {
			delay := next.Sub(now)
			if delay <= 0 {
				// The time-window boundary is due. Bump the revision so the
				// caller immediately fetches the effective ACL snapshot.
				c.bumpRevisionLocked()
				revision := c.revision
				c.mu.Unlock()
				return revision
			}
			timer = time.NewTimer(delay)
			transition = timer.C
		}
		c.mu.Unlock()

		select {
		case <-ctx.Done():
			if timer != nil {
				timer.Stop()
			}
			return c.Revision()
		case <-changed:
			if timer != nil {
				timer.Stop()
			}
			// Loop to re-check the revision and the next boundary.
		case <-transition:
			c.mu.Lock()
			if c.revision > since {
				revision := c.revision
				c.mu.Unlock()
				return revision
			}
			c.bumpRevisionLocked()
			revision := c.revision
			c.mu.Unlock()
			return revision
		}
	}
}

// Revision returns the current overlay policy revision.
func (c *Controller) Revision() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.revision
}

const maxNetworkACLRules = 1024

// ListNetworkACL returns the administrator rules scoped to one network.
func (c *Controller) ListNetworkACL(networkUID uint64) []*protocol.OverlayAclRule {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]*protocol.OverlayAclRule, 0)
	for _, rule := range c.baseACL {
		if rule.GetNetworkUid() != networkUID {
			continue
		}
		out = append(out, proto.Clone(rule).(*protocol.OverlayAclRule))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].GetId() < out[j].GetId() })
	return out
}

// ReplaceNetworkACL atomically replaces the administrator rules of one network.
// Global rules (network_uid 0, typically startup policy) are preserved. Rule
// IDs are reassigned; the returned rules carry the new IDs and revision.
func (c *Controller) ReplaceNetworkACL(networkUID uint64, rules []*protocol.OverlayAclRule) ([]*protocol.OverlayAclRule, uint64, error) {
	if networkUID == 0 {
		return nil, 0, errors.New("network_uid is required")
	}
	if len(rules) > maxNetworkACLRules {
		return nil, 0, fmt.Errorf("too many ACL rules (%d > %d)", len(rules), maxNetworkACLRules)
	}
	prepared := make([]*protocol.OverlayAclRule, 0, len(rules))
	for i, rule := range rules {
		if rule == nil {
			return nil, 0, fmt.Errorf("ACL rule %d is empty", i+1)
		}
		clone := proto.Clone(rule).(*protocol.OverlayAclRule)
		clone.NetworkUid = networkUID
		clone.Id = 0
		if err := overlayacl.ValidateRule(clone); err != nil {
			return nil, 0, fmt.Errorf("ACL rule %d: %w", i+1, err)
		}
		prepared = append(prepared, clone)
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	revision := c.revision + 1
	kept := make([]*protocol.OverlayAclRule, 0, len(c.baseACL)+len(prepared))
	for _, rule := range c.baseACL {
		if rule.GetNetworkUid() != networkUID {
			kept = append(kept, rule)
		}
	}
	for _, rule := range prepared {
		c.nextACLID++
		rule.Id = c.nextACLID
		rule.Revision = revision
		kept = append(kept, rule)
	}
	c.baseACL = kept
	c.revision = revision
	c.notifyRevisionLocked()
	out := make([]*protocol.OverlayAclRule, 0, len(prepared))
	for _, rule := range prepared {
		out = append(out, proto.Clone(rule).(*protocol.OverlayAclRule))
	}
	return out, revision, nil
}

// GatewaySync returns a full snapshot for one registered site: the clients
// currently bound to its network (VIP and libp2p peer), its own prefix
// mappings, the network site table, and the ACL/access grants owned by this site.
// Gateways use the client bindings for per-stream source validation.
func (c *Controller) GatewaySync(remote peer.ID, req *protocol.OverlayGatewaySyncRequest) (*protocol.OverlayGatewaySyncResponse, *Error) {
	if remote == "" {
		return nil, newError(protocol.OverlayError_CODE_UNAUTHENTICATED, "missing remote peer")
	}
	if len(req.GetPeerId()) == 0 || !bytes.Equal(req.GetPeerId(), []byte(remote)) {
		return nil, newError(protocol.OverlayError_CODE_INVALID_REQUEST, "peer_id does not match the stream peer")
	}
	if req.GetNetworkUid() == 0 {
		return nil, newError(protocol.OverlayError_CODE_INVALID_REQUEST, "network_uid is required")
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	networkUID := req.GetNetworkUid()
	gw := c.gatewayLocked(networkUID, remote)
	if gw == nil {
		return nil, newError(protocol.OverlayError_CODE_NETWORK_FORBIDDEN,
			"gateway is not registered for network %d", networkUID)
	}
	now := c.now()
	gw.lastSeen = now
	resp := &protocol.OverlayGatewaySyncResponse{
		PolicyRevision:   c.revision,
		RenewIntervalSec: c.renewSeconds(),
	}
	for _, binding := range c.clients {
		if binding.peerID == "" || !slices.Contains(binding.networks, networkUID) {
			continue
		}
		resp.Clients = append(resp.Clients, &protocol.OverlayClientBinding{
			DeviceId:     binding.deviceID,
			UserId:       binding.userID,
			PeerId:       []byte(binding.peerID),
			Networks:     slices.Clone(binding.networks),
			VirtualIp:    binding.virtualIP.String(),
			LastSeenUnix: binding.lastSeen.Unix(),
		})
	}
	sort.Slice(resp.Clients, func(i, j int) bool {
		return bytes.Compare(resp.Clients[i].PeerId, resp.Clients[j].PeerId) < 0
	})
	for _, real := range sortedReals(gw.prefixes) {
		resp.Prefixes = append(resp.Prefixes, &protocol.OverlayPrefixMapping{
			RealPrefix:    real.String(),
			VirtualPrefix: gw.prefixes[real].String(),
		})
	}
	resp.Sites = c.sitesLocked(networkUID)
	for _, real := range gw.allowedRealAddresses {
		for _, realPrefix := range sortedReals(gw.prefixes) {
			if !realPrefix.Contains(real) {
				continue
			}
			mapped, err := overlay.MapAddr(real, realPrefix, gw.prefixes[realPrefix])
			if err != nil {
				continue
			}
			// Administrative rules for this destination replace the gateway's
			// default any/any allow. The gateway then enforces an allowlist:
			// traffic that matches no admin rule is dropped.
			if c.adminACLGovernsLocked(networkUID, mapped) ||
				c.accessGrantGovernsLocked(networkUID, remote, mapped) {
				break
			}
			resp.Acl = append(resp.Acl, &protocol.OverlayAclRule{
				NetworkUid: networkUID,
				DestPrefix: mapped.String() + "/32",
				Protocol:   "any",
				Ports:      "any",
				Action:     "allow",
				Enabled:    true,
				Revision:   c.revision,
			})
			break
		}
	}
	for _, rule := range c.baseACL {
		if !aclRuleActive(rule, now) {
			continue
		}
		if uid := rule.GetNetworkUid(); uid != 0 && uid != networkUID {
			continue
		}
		clone := proto.Clone(rule).(*protocol.OverlayAclRule)
		clone.Revision = c.revision
		resp.Acl = append(resp.Acl, clone)
	}
	c.appendAccessGrantACLLocked(networkUID, remote, resp)
	resp.AccessGrants = c.gatewayAccessGrantsLocked(networkUID, remote)
	return resp, nil
}

// aclRuleActive reports whether an enabled ACL rule is inside its optional
// time window. A zero boundary is unbounded; not_after is exclusive.
func aclRuleActive(rule *protocol.OverlayAclRule, now time.Time) bool {
	if rule == nil || !rule.GetEnabled() {
		return false
	}
	unix := now.Unix()
	if before := rule.GetNotBefore(); before > 0 && unix < before {
		return false
	}
	if after := rule.GetNotAfter(); after > 0 && unix >= after {
		return false
	}
	return true
}

// nextACLTransitionLocked returns the nearest future time-window boundary of
// any enabled administrator rule.
func (c *Controller) nextACLTransitionLocked(now time.Time) (time.Time, bool) {
	unix := now.Unix()
	var next time.Time
	for _, rule := range c.baseACL {
		if rule == nil || !rule.GetEnabled() {
			continue
		}
		for _, boundary := range []int64{rule.GetNotBefore(), rule.GetNotAfter()} {
			if boundary <= unix {
				continue
			}
			at := time.Unix(boundary, 0)
			if next.IsZero() || at.Before(next) {
				next = at
			}
		}
	}
	return next, !next.IsZero()
}

// adminACLGovernsLocked reports whether an enabled administrator rule covers
// a destination on this network. Device-scoped rules also govern the access
// grant: the gateway applies them as a complete allowlist, so traffic from
// other devices falls through to the default drop.
func (c *Controller) adminACLGovernsLocked(networkUID uint64, dest netip.Addr) bool {
	for _, rule := range c.baseACL {
		if !rule.GetEnabled() {
			continue
		}
		if uid := rule.GetNetworkUid(); uid != 0 && uid != networkUID {
			continue
		}
		prefix, err := overlayacl.ParseIPv4Prefix(rule.GetDestPrefix(), "dest_prefix")
		if err != nil {
			continue // New rejects malformed enabled rules; stay resilient here.
		}
		if prefix.Contains(dest) {
			return true
		}
	}
	return false
}

func parseAllowedRealAddresses(raw []string, reals []netip.Prefix) ([]netip.Addr, error) {
	seen := make(map[netip.Addr]struct{}, len(raw))
	out := make([]netip.Addr, 0, len(raw))
	for _, value := range raw {
		addr, err := netip.ParseAddr(value)
		if err != nil {
			return nil, fmt.Errorf("allowed_real_address %q: %w", value, err)
		}
		addr = addr.Unmap()
		if !addr.Is4() {
			return nil, fmt.Errorf("allowed_real_address %q is not IPv4", value)
		}
		inside := false
		for _, prefix := range reals {
			if prefix.Contains(addr) {
				inside = true
				break
			}
		}
		if !inside {
			return nil, fmt.Errorf("allowed_real_address %q is outside the registered real prefixes", value)
		}
		if _, ok := seen[addr]; ok {
			continue
		}
		seen[addr] = struct{}{}
		out = append(out, addr)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Compare(out[j]) < 0 })
	return out, nil
}

// ExpireClients releases bindings whose lastSeen is before the cutoff and
// removes them from future gateway snapshots. The control-plane owner decides
// the lease TTL and calls this from its sweep loop.
func (c *Controller) ExpireClients(before time.Time) []uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	var expired []uint64
	for pid, binding := range c.clients {
		if !binding.lastSeen.Before(before) {
			continue
		}
		_ = c.pools.ReleaseClient(binding.virtualIP)
		delete(c.clients, pid)
		delete(c.sessions, pid)
		expired = append(expired, binding.deviceID)
	}
	if len(expired) > 0 {
		c.bumpRevisionLocked()
		sort.Slice(expired, func(i, j int) bool { return expired[i] < expired[j] })
	}
	return expired
}

// ClientBinding returns a device's virtual IP and networks (for tests/admin).
func (c *Controller) ClientBinding(deviceID uint64) (netip.Addr, []uint64, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, binding := range c.clients {
		if binding.deviceID == deviceID {
			return binding.virtualIP, slices.Clone(binding.networks), true
		}
	}
	return netip.Addr{}, nil, false
}

// AuditEvents returns a copy of the accepted audit buffer.
func (c *Controller) AuditEvents() []*protocol.OverlayAuditEvent {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]*protocol.OverlayAuditEvent, 0, len(c.audit))
	for _, event := range c.audit {
		out = append(out, proto.Clone(event).(*protocol.OverlayAuditEvent))
	}
	return out
}

func (c *Controller) snapshotLocked(binding *clientBinding) *protocol.OverlayJoinResponse {
	resp := &protocol.OverlayJoinResponse{
		VirtualIp:        binding.virtualIP.String(),
		Dns:              &protocol.OverlayDnsConfig{},
		PolicyRevision:   c.revision,
		RenewIntervalSec: c.renewSeconds(),
		CenterPublicKey:  slices.Clone(c.centerKey),
	}
	for _, network := range binding.networks {
		for _, gw := range c.networkGatewaysLocked(network) {
			endpoint := gatewayEndpoint(gw)
			resp.Gateways = append(resp.Gateways, endpoint)
			for _, real := range sortedReals(gw.prefixes) {
				resp.Routes = append(resp.Routes, &protocol.OverlayRoute{
					VirtualPrefix: gw.prefixes[real].String(),
					NetworkUid:    network,
					Candidates:    []*protocol.OverlayGatewayEndpoint{endpoint},
				})
			}
		}
	}
	resp.Acl = c.aclLocked(binding)
	resp.AccessGrants = c.clientAccessGrantsLocked(binding)
	return resp
}

func (c *Controller) aclLocked(binding *clientBinding) []*protocol.OverlayAclRule {
	if len(c.baseACL) > 0 {
		now := c.now()
		out := make([]*protocol.OverlayAclRule, 0, len(c.baseACL))
		for _, rule := range c.baseACL {
			if !aclRuleActive(rule, now) {
				continue
			}
			networkUID := rule.GetNetworkUid()
			if networkUID != 0 && !slices.Contains(binding.networks, networkUID) {
				continue
			}
			if devices := rule.GetDeviceIds(); len(devices) > 0 &&
				!slices.Contains(devices, binding.deviceID) {
				continue
			}
			clone := proto.Clone(rule).(*protocol.OverlayAclRule)
			clone.Revision = c.revision
			out = append(out, clone)
		}
		return out
	}
	var out []*protocol.OverlayAclRule
	for _, network := range binding.networks {
		for _, gw := range c.networkGatewaysLocked(network) {
			for _, real := range sortedReals(gw.prefixes) {
				out = append(out, &protocol.OverlayAclRule{
					NetworkUid: network,
					DeviceIds:  []uint64{binding.deviceID},
					SrcPrefix:  binding.virtualIP.String() + "/32",
					DestPrefix: gw.prefixes[real].String(),
					Protocol:   "any",
					Ports:      "any",
					Action:     "allow",
					Enabled:    true,
					Revision:   c.revision,
				})
			}
		}
	}
	return out
}

func (c *Controller) renewSeconds() uint32 {
	seconds := uint32(c.renew / time.Second)
	if seconds == 0 {
		seconds = 1
	}
	return seconds
}

func gatewayEndpoint(gw *gateway) *protocol.OverlayGatewayEndpoint {
	return &protocol.OverlayGatewayEndpoint{
		PeerId:         []byte(gw.peerID),
		Region:         gw.region,
		Addrs:          slices.Clone(gw.addrs),
		RelayAddrs:     slices.Clone(gw.relayAddrs),
		Capabilities:   slices.Clone(gw.capabilities),
		OverlayEnabled: gw.overlayEnabled,
		ForwardMode:    gw.forwardMode,
	}
}

func sortedReals(prefixes map[netip.Prefix]netip.Prefix) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(prefixes))
	for real := range prefixes {
		out = append(out, real)
	}
	sort.Slice(out, func(i, j int) bool {
		if cmp := out[i].Addr().Compare(out[j].Addr()); cmp != 0 {
			return cmp < 0
		}
		return out[i].Bits() < out[j].Bits()
	})
	return out
}

func parseRealPrefixes(raw []string) ([]netip.Prefix, error) {
	seen := make(map[netip.Prefix]struct{}, len(raw))
	out := make([]netip.Prefix, 0, len(raw))
	for _, value := range raw {
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			return nil, fmt.Errorf("real_prefix %q: %w", value, err)
		}
		prefix = prefix.Masked()
		if !prefix.Addr().Is4() {
			return nil, fmt.Errorf("real_prefix %q is not IPv4", value)
		}
		if prefix.Bits() < 8 || prefix.Bits() > 30 {
			return nil, fmt.Errorf("real_prefix %q must be between /8 and /30", value)
		}
		if _, ok := seen[prefix]; ok {
			continue
		}
		seen[prefix] = struct{}{}
		out = append(out, prefix)
	}
	sort.Slice(out, func(i, j int) bool {
		if cmp := out[i].Addr().Compare(out[j].Addr()); cmp != 0 {
			return cmp < 0
		}
		return out[i].Bits() < out[j].Bits()
	})
	for i := range out {
		for j := i + 1; j < len(out); j++ {
			if out[i].Overlaps(out[j]) {
				return nil, fmt.Errorf("real prefixes %s and %s overlap", out[i], out[j])
			}
		}
	}
	return out, nil
}

// validateSiteRealPrefix rejects site prefixes that cannot be routed as LAN
// destinations. Default routes are already excluded by parseRealPrefixes.
func validateSiteRealPrefix(prefix netip.Prefix) error {
	addr := prefix.Addr()
	switch {
	case addr.IsUnspecified():
		return fmt.Errorf("real prefix %s is the unspecified address", prefix)
	case addr.IsLoopback():
		return fmt.Errorf("real prefix %s is loopback", prefix)
	case addr.IsMulticast() || addr.IsInterfaceLocalMulticast() || addr.IsLinkLocalMulticast():
		return fmt.Errorf("real prefix %s is multicast", prefix)
	case addr.IsLinkLocalUnicast():
		return fmt.Errorf("real prefix %s is link-local", prefix)
	}
	return nil
}

const (
	maxCapabilities     = 64
	maxCapabilityLength = 64
)

// normalizeCapabilities sorts and de-duplicates site capabilities so
// re-registration with a different order does not bump the overlay revision.
func normalizeCapabilities(raw []string) ([]string, error) {
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, value := range raw {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		if len(value) > maxCapabilityLength {
			return nil, fmt.Errorf("capability %q is longer than %d bytes", value, maxCapabilityLength)
		}
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		out = append(out, value)
	}
	if len(out) > maxCapabilities {
		return nil, fmt.Errorf("too many capabilities (%d > %d)", len(out), maxCapabilities)
	}
	sort.Strings(out)
	return out, nil
}

func validateMultiaddrs(field string, values []string) *Error {
	for _, value := range values {
		if value == "" {
			return newError(protocol.OverlayError_CODE_INVALID_REQUEST, "%s contains an empty address", field)
		}
		if _, err := ma.NewMultiaddr(value); err != nil {
			return newError(protocol.OverlayError_CODE_INVALID_REQUEST, "%s %q: %v", field, value, err)
		}
	}
	return nil
}

func authorizeNetworks(identity Identity, requested []uint64) ([]uint64, *Error) {
	if identity.DeviceID == 0 || identity.PeerID == "" {
		return nil, newError(protocol.OverlayError_CODE_UNAUTHENTICATED, "missing device identity")
	}
	allowed := normalizeNetworks(identity.Networks)
	if len(requested) == 0 {
		if len(allowed) == 0 {
			return nil, newError(protocol.OverlayError_CODE_NETWORK_FORBIDDEN, "no networks are authorized")
		}
		return allowed, nil
	}
	out := normalizeNetworks(requested)
	for _, network := range out {
		if network == 0 || !slices.Contains(allowed, network) {
			return nil, newError(protocol.OverlayError_CODE_NETWORK_FORBIDDEN,
				"network %d is not authorized", network)
		}
	}
	return out, nil
}

func normalizeNetworks(networks []uint64) []uint64 {
	out := slices.Clone(networks)
	slices.Sort(out)
	return slices.Compact(out)
}

func intersectNetworks(a, b []uint64) []uint64 {
	allowed := make(map[uint64]struct{}, len(b))
	for _, network := range b {
		allowed[network] = struct{}{}
	}
	var out []uint64
	for _, network := range normalizeNetworks(a) {
		if _, ok := allowed[network]; ok {
			out = append(out, network)
		}
	}
	return out
}
