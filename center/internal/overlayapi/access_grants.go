package overlayapi

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/libp2p/go-libp2p/core/peer"

	"github.com/lanmusec/teleporter/center/internal/overlay"
	protocol "github.com/lanmusec/teleporter/proto"
	"github.com/lanmusec/teleporter/shared/overlayacl"
)

const (
	maxNetworkAccessGrants = 1024
	maxAccessGrantNameLen  = 64
)

// ErrAccessGrantMappingUnavailable means an access grant cannot be mapped because no
// gateway real prefix currently covers it.
var ErrAccessGrantMappingUnavailable = errors.New("overlayapi: access grant is not covered by a registered gateway prefix")

// ErrAccessGrantGatewayAmbiguous means a request omitted gateway_peer_id and more
// than one site covers the access grant address. The administrator must choose a
// site.
var ErrAccessGrantGatewayAmbiguous = errors.New("overlayapi: access grant address is covered by multiple gateways")

// ErrAccessGrantGatewayNotFound means the requested owner site is not registered.
var ErrAccessGrantGatewayNotFound = errors.New("overlayapi: access grant gateway is not registered for this network")

// ErrAccessGrantGatewayMismatch means the access grant address is not inside any real
// prefix of the requested owner site.
var ErrAccessGrantGatewayMismatch = errors.New("overlayapi: access grant address is outside the owner gateway prefixes")

// AccessGrantPermission is one allowed L4 service for an access grant.
type AccessGrantPermission struct {
	Protocol string `json:"protocol,omitempty"`
	Ports    string `json:"ports,omitempty"`
}

// AccessGrantSpec is the administrator input for one real /32 -> virtual /32
// access grant. GatewayPeerID selects the owning site. It may be omitted when
// exactly one registered site covers the real address. Allowed users are
// expanded to their currently joined devices by the center when generating
// gateway ACL rules.
type AccessGrantSpec struct {
	Name           string                  `json:"name"`
	RealPrefix     string                  `json:"real_prefix"`
	GatewayPeerID  string                  `json:"gateway_peer_id,omitempty"`
	AllowedUserIDs []uint64                `json:"allowed_user_ids"`
	Permissions    []AccessGrantPermission `json:"permissions"`
	Enabled        bool                    `json:"enabled"`
}

// AccessGrantView is the read model returned to the management API. The
// recommended fields describe the center's choice before client-local route
// conflicts are considered.
type AccessGrantView struct {
	ID                 uint64                  `json:"id"`
	Name               string                  `json:"name"`
	RealPrefix         string                  `json:"real_prefix"`
	VirtualPrefix      string                  `json:"virtual_prefix,omitempty"`
	GatewayPeerID      string                  `json:"gateway_peer_id,omitempty"`
	GatewayDisplayName string                  `json:"gateway_display_name,omitempty"`
	Region             string                  `json:"region,omitempty"`
	SiteOnline         bool                    `json:"site_online"`
	Conflict           bool                    `json:"conflict"`
	ConflictGroup      string                  `json:"conflict_group,omitempty"`
	RecommendedMode    string                  `json:"recommended_mode,omitempty"`
	RecommendedAddress string                  `json:"recommended_address,omitempty"`
	UnavailableReason  string                  `json:"unavailable_reason,omitempty"`
	AllowedUserIDs     []uint64                `json:"allowed_user_ids"`
	Permissions        []AccessGrantPermission `json:"permissions"`
	Enabled            bool                    `json:"enabled"`
}

type accessGrant struct {
	id           uint64
	name         string
	networkUID   uint64
	gatewayPeer  peer.ID
	realAddr     netip.Addr
	allowedUsers []uint64
	permissions  []AccessGrantPermission
	enabled      bool
}

type normalizedAccessGrant struct {
	name         string
	gatewayPeer  peer.ID
	realAddr     netip.Addr
	allowedUsers []uint64
	permissions  []AccessGrantPermission
	enabled      bool
}

type accessGrantKey struct {
	gatewayPeer peer.ID
	addr        netip.Addr
}

// ListNetworkAccessGrants returns a copy of one network's grants. Virtual
// addresses and site metadata are derived from the current gateway mappings;
// they are unavailable when the owner site has no current mapping.
func (c *Controller) ListNetworkAccessGrants(networkUID uint64) ([]AccessGrantView, uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	grants := append([]*accessGrant(nil), c.accessGrants[networkUID]...)
	sort.Slice(grants, func(i, j int) bool { return grants[i].id < grants[j].id })
	conflicts := c.conflictingAccessGrantIDsLocked(networkUID, grants)
	out := make([]AccessGrantView, 0, len(grants))
	for _, t := range grants {
		out = append(out, c.accessGrantViewLocked(networkUID, t, conflicts[t.id]))
	}
	return out, c.revision
}

// ReplaceNetworkAccessGrants atomically replaces all grants of one network. Each
// access grant must be a /32 covered by the real prefixes of its owner site. A
// request may omit gateway_peer_id when exactly one registered site covers the
// address. Rule IDs are assigned by the center.
func (c *Controller) ReplaceNetworkAccessGrants(networkUID uint64, specs []AccessGrantSpec) ([]AccessGrantView, uint64, error) {
	if networkUID == 0 {
		return nil, 0, errors.New("network_uid is required")
	}
	if len(specs) > maxNetworkAccessGrants {
		return nil, 0, fmt.Errorf("too many grants (%d > %d)", len(specs), maxNetworkAccessGrants)
	}
	normalized := make([]normalizedAccessGrant, 0, len(specs))
	for i, spec := range specs {
		nt, err := normalizeAccessGrant(spec)
		if err != nil {
			return nil, 0, fmt.Errorf("access grant %d: %w", i+1, err)
		}
		normalized = append(normalized, nt)
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	seen := make(map[accessGrantKey]struct{}, len(normalized))
	for i := range normalized {
		owner, err := c.resolveAccessGrantOwnerLocked(networkUID, normalized[i].gatewayPeer, normalized[i].realAddr)
		if err != nil {
			return nil, 0, fmt.Errorf("access grant %d: %w", i+1, err)
		}
		normalized[i].gatewayPeer = owner.peerID
		key := accessGrantKey{gatewayPeer: owner.peerID, addr: normalized[i].realAddr}
		if _, ok := seen[key]; ok {
			return nil, 0, fmt.Errorf("access grant %d: duplicate real address %s for gateway %s",
				i+1, normalized[i].realAddr, owner.peerID)
		}
		seen[key] = struct{}{}
		if _, ok := c.accessGrantVirtualAddrLocked(networkUID, owner.peerID, normalized[i].realAddr); !ok {
			return nil, 0, fmt.Errorf("%w (access grant %d: %s)", ErrAccessGrantMappingUnavailable, i+1, normalized[i].realAddr)
		}
	}

	nextID := c.nextAccessGrantID
	if nextID == 0 {
		nextID = 1
	}
	replacement := make([]*accessGrant, 0, len(normalized))
	for _, nt := range normalized {
		replacement = append(replacement, &accessGrant{
			id:           nextID,
			name:         nt.name,
			networkUID:   networkUID,
			gatewayPeer:  nt.gatewayPeer,
			realAddr:     nt.realAddr,
			allowedUsers: slices.Clone(nt.allowedUsers),
			permissions:  cloneAccessGrantPermissions(nt.permissions),
			enabled:      nt.enabled,
		})
		nextID++
	}
	c.nextAccessGrantID = nextID
	c.accessGrants[networkUID] = replacement
	c.revision++
	c.notifyRevisionLocked()

	conflicts := c.conflictingAccessGrantIDsLocked(networkUID, replacement)
	out := make([]AccessGrantView, 0, len(replacement))
	for _, t := range replacement {
		out = append(out, c.accessGrantViewLocked(networkUID, t, conflicts[t.id]))
	}
	return out, c.revision, nil
}

// resolveAccessGrantOwnerLocked selects the owner site for an access grant. An explicit
// owner must exist and cover the address. Without an explicit owner exactly
// one covering site is required.
func (c *Controller) resolveAccessGrantOwnerLocked(networkUID uint64, ownerPeer peer.ID, real netip.Addr) (*gateway, error) {
	if ownerPeer != "" {
		gw := c.gatewayLocked(networkUID, ownerPeer)
		if gw == nil {
			return nil, fmt.Errorf("%w: %s", ErrAccessGrantGatewayNotFound, ownerPeer)
		}
		if _, _, ok := gatewayPrefixForAddr(gw, real); !ok {
			return nil, fmt.Errorf("%w: %s is outside gateway %s", ErrAccessGrantGatewayMismatch, real, ownerPeer)
		}
		return gw, nil
	}
	covering := c.gatewaysCoveringLocked(networkUID, real)
	switch len(covering) {
	case 0:
		return nil, fmt.Errorf("%w: %s", ErrAccessGrantMappingUnavailable, real)
	case 1:
		return covering[0], nil
	default:
		return nil, fmt.Errorf("%w: %s", ErrAccessGrantGatewayAmbiguous, real)
	}
}

func normalizeAccessGrant(spec AccessGrantSpec) (normalizedAccessGrant, error) {
	name, err := normalizeAccessGrantName(spec.Name)
	if err != nil {
		return normalizedAccessGrant{}, err
	}
	prefix, err := overlayacl.ParseIPv4Prefix(spec.RealPrefix, "real_prefix")
	if err != nil {
		return normalizedAccessGrant{}, err
	}
	if prefix.Bits() != 32 {
		return normalizedAccessGrant{}, fmt.Errorf("real_prefix %q must be a single host (/32)", spec.RealPrefix)
	}
	var gatewayPeer peer.ID
	if value := strings.TrimSpace(spec.GatewayPeerID); value != "" {
		decoded, err := peer.Decode(value)
		if err != nil {
			return normalizedAccessGrant{}, fmt.Errorf("gateway_peer_id %q: %w", value, err)
		}
		gatewayPeer = decoded
	}
	users := make([]uint64, 0, len(spec.AllowedUserIDs))
	seenUsers := make(map[uint64]struct{}, len(spec.AllowedUserIDs))
	for _, id := range spec.AllowedUserIDs {
		if id == 0 {
			return normalizedAccessGrant{}, errors.New("allowed_user_ids must be non-zero")
		}
		if _, ok := seenUsers[id]; ok {
			continue
		}
		seenUsers[id] = struct{}{}
		users = append(users, id)
	}
	if len(users) == 0 {
		return normalizedAccessGrant{}, errors.New("at least one allowed user is required")
	}
	sort.Slice(users, func(i, j int) bool { return users[i] < users[j] })
	if len(spec.Permissions) == 0 {
		return normalizedAccessGrant{}, errors.New("at least one permission is required")
	}
	permissions := make([]AccessGrantPermission, 0, len(spec.Permissions))
	seenPermissions := make(map[string]struct{}, len(spec.Permissions))
	for i, permission := range spec.Permissions {
		protocolName, err := overlayacl.ParseProtocol(permission.Protocol)
		if err != nil {
			return normalizedAccessGrant{}, fmt.Errorf("permission %d: %w", i+1, err)
		}
		ports, err := overlayacl.ParsePorts(protocolName, permission.Ports)
		if err != nil {
			return normalizedAccessGrant{}, fmt.Errorf("permission %d: %w", i+1, err)
		}
		normalizedPorts := "any"
		if len(ports) > 0 {
			normalizedPorts = strings.Join(ports, ",")
		}
		key := string(protocolName) + "|" + normalizedPorts
		if _, ok := seenPermissions[key]; ok {
			continue
		}
		seenPermissions[key] = struct{}{}
		permissions = append(permissions, AccessGrantPermission{
			Protocol: string(protocolName),
			Ports:    normalizedPorts,
		})
	}
	if len(permissions) == 0 {
		return normalizedAccessGrant{}, errors.New("at least one permission is required")
	}
	return normalizedAccessGrant{
		name:         name,
		gatewayPeer:  gatewayPeer,
		realAddr:     prefix.Addr(),
		allowedUsers: users,
		permissions:  permissions,
		enabled:      spec.Enabled,
	}, nil
}

func normalizeAccessGrantName(raw string) (string, error) {
	name := strings.TrimSpace(raw)
	if name == "" {
		return "", errors.New("name is required")
	}
	if utf8.RuneCountInString(name) > maxAccessGrantNameLen {
		return "", fmt.Errorf("name must be at most %d characters", maxAccessGrantNameLen)
	}
	for _, r := range name {
		if unicode.IsControl(r) {
			return "", errors.New("name must not contain control characters")
		}
	}
	return name, nil
}

// conflictingAccessGrantIDsLocked marks enabled, currently usable grants that
// share a real /32 with another access grant in the same network. Grants whose
// owner site has no mapping are not accessible, so they neither conflict nor
// force a peer access grant into virtual mode. The key is the access grant ID;
// the value is a stable diagnostic group name.
func (c *Controller) conflictingAccessGrantIDsLocked(networkUID uint64, grants []*accessGrant) map[uint64]string {
	byAddr := make(map[netip.Addr][]*accessGrant)
	for _, t := range grants {
		if !t.enabled {
			continue
		}
		if _, reason := c.accessGrantAvailabilityLocked(networkUID, t); reason != "" {
			continue
		}
		byAddr[t.realAddr] = append(byAddr[t.realAddr], t)
	}
	out := make(map[uint64]string)
	for addr, group := range byAddr {
		if len(group) < 2 {
			continue
		}
		name := "same-address:" + netip.PrefixFrom(addr, 32).String()
		for _, t := range group {
			out[t.id] = name
		}
	}
	return out
}

func (c *Controller) accessGrantViewLocked(networkUID uint64, t *accessGrant, conflictGroup string) AccessGrantView {
	view := AccessGrantView{
		ID:             t.id,
		Name:           t.name,
		RealPrefix:     netip.PrefixFrom(t.realAddr, 32).String(),
		GatewayPeerID:  t.gatewayPeer.String(),
		Conflict:       conflictGroup != "",
		ConflictGroup:  conflictGroup,
		AllowedUserIDs: slices.Clone(t.allowedUsers),
		Permissions:    cloneAccessGrantPermissions(t.permissions),
		Enabled:        t.enabled,
	}
	gw := c.gatewayLocked(networkUID, t.gatewayPeer)
	if gw != nil {
		view.Region = gw.region
		view.SiteOnline = true
	}
	virtual, reason := c.accessGrantAvailabilityLocked(networkUID, t)
	if reason != "" {
		view.RecommendedMode = "unavailable"
		view.UnavailableReason = reason
		return view
	}
	view.VirtualPrefix = netip.PrefixFrom(virtual, 32).String()
	// Real access needs both the global switch and the owner's access grant-real-v1
	// capability. Conflicts always force virtual.
	switch {
	case conflictGroup != "" || !c.accessGrantRealAllowedLocked(gw):
		view.RecommendedMode = siteModeVirtual
		view.RecommendedAddress = virtual.String()
	default:
		view.RecommendedMode = siteModeReal
		view.RecommendedAddress = t.realAddr.String()
	}
	return view
}

// accessGrantRealAllowedLocked reports whether the controller policy and the owner
// site both permit real-address access grant access. Callers must hold c.mu.
func (c *Controller) accessGrantRealAllowedLocked(gw *gateway) bool {
	return c.accessGrantReal && gw != nil &&
		slices.Contains(gw.capabilities, protocol.CapabilityAccessGrantRealV1)
}

// accessGrantAvailabilityLocked derives an access grant's virtual address from its owner
// site mapping, or explains why the access grant is currently unusable. An owner
// written to the state but no longer registered keeps the access grant configured
// but unavailable; it must not be silently re-homed to another site.
func (c *Controller) accessGrantAvailabilityLocked(networkUID uint64, t *accessGrant) (netip.Addr, string) {
	if t.gatewayPeer == "" {
		return netip.Addr{}, "access grant has no owner site"
	}
	gw := c.gatewayLocked(networkUID, t.gatewayPeer)
	if gw == nil {
		return netip.Addr{}, "owner site is not registered"
	}
	realPrefix, virtualPrefix, ok := gatewayPrefixForAddr(gw, t.realAddr)
	if !ok {
		return netip.Addr{}, "access grant address is outside the owner site prefixes"
	}
	virtual, err := overlay.MapAddr(t.realAddr, realPrefix, virtualPrefix)
	if err != nil {
		return netip.Addr{}, "access grant mapping failed"
	}
	return virtual, ""
}

func cloneAccessGrantPermissions(in []AccessGrantPermission) []AccessGrantPermission {
	if len(in) == 0 {
		return nil
	}
	out := make([]AccessGrantPermission, len(in))
	copy(out, in)
	return out
}

type accessibleAccessGrant struct {
	network uint64
	grant   *accessGrant
	virtual netip.Addr
	gateway *gateway
}

// clientAccessGrantsLocked returns the enabled grants the binding's user may
// access across all of the device's networks. Same-address grants on one
// device are all forced to virtual; otherwise the owner's access grant-real-v1
// capability and the controller switch select real access.
func (c *Controller) clientAccessGrantsLocked(binding *clientBinding) []*protocol.OverlayAccessGrant {
	if binding == nil || binding.userID == 0 {
		return nil
	}
	var accessible []accessibleAccessGrant
	for _, network := range binding.networks {
		for _, t := range c.accessGrants[network] {
			if !t.enabled || !slices.Contains(t.allowedUsers, binding.userID) {
				continue
			}
			gw := c.gatewayLocked(network, t.gatewayPeer)
			if gw == nil {
				continue
			}
			virtual, ok := c.accessGrantVirtualAddrLocked(network, t.gatewayPeer, t.realAddr)
			if !ok {
				continue
			}
			accessible = append(accessible, accessibleAccessGrant{
				network: network,
				grant:   t,
				virtual: virtual,
				gateway: gw,
			})
		}
	}
	counts := make(map[netip.Addr]int, len(accessible))
	for _, entry := range accessible {
		counts[entry.grant.realAddr]++
	}
	out := make([]*protocol.OverlayAccessGrant, 0, len(accessible))
	for _, entry := range accessible {
		t := entry.grant
		virtual := entry.virtual.String()
		conflict := counts[t.realAddr] > 1
		mode, access := siteModeVirtual, virtual
		if !conflict && c.accessGrantRealAllowedLocked(entry.gateway) {
			mode, access = siteModeReal, t.realAddr.String()
		}
		out = append(out, &protocol.OverlayAccessGrant{
			Id:             t.id,
			NetworkUid:     entry.network,
			Name:           t.name,
			VirtualAddress: virtual,
			RealAddress:    t.realAddr.String(),
			AccessAddress:  access,
			AccessMode:     mode,
			GatewayPeerId:  []byte(entry.gateway.peerID),
			Region:         entry.gateway.region,
			Conflict:       conflict,
			Permissions:    accessGrantProtocolPermissions(t.permissions),
		})
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].GetNetworkUid() != out[j].GetNetworkUid() {
			return out[i].GetNetworkUid() < out[j].GetNetworkUid()
		}
		return out[i].GetId() < out[j].GetId()
	})
	return out
}

func accessGrantProtocolPermissions(in []AccessGrantPermission) []*protocol.OverlayAccessGrantPermission {
	if len(in) == 0 {
		return nil
	}
	out := make([]*protocol.OverlayAccessGrantPermission, 0, len(in))
	for _, permission := range in {
		out = append(out, &protocol.OverlayAccessGrantPermission{
			Protocol: permission.Protocol,
			Ports:    permission.Ports,
		})
	}
	return out
}

// accessGrantVirtualAddrLocked maps a real access grant through the prefixes of its
// owner site. Callers must hold c.mu.
func (c *Controller) accessGrantVirtualAddrLocked(networkUID uint64, owner peer.ID, real netip.Addr) (netip.Addr, bool) {
	gw := c.gatewayLocked(networkUID, owner)
	if gw == nil {
		return netip.Addr{}, false
	}
	realPrefix, virtualPrefix, ok := gatewayPrefixForAddr(gw, real)
	if !ok {
		return netip.Addr{}, false
	}
	mapped, err := overlay.MapAddr(real, realPrefix, virtualPrefix)
	if err != nil {
		return netip.Addr{}, false
	}
	return mapped, true
}

// accessGrantGovernsLocked reports whether an administrator access grant mapping owned by
// owner covers a virtual destination. Such destinations must not fall back to
// the legacy gateway-provided any/any access grant allow. Disabled grants still
// govern so disabling an access grant cannot reopen the legacy allow.
func (c *Controller) accessGrantGovernsLocked(networkUID uint64, owner peer.ID, dest netip.Addr) bool {
	for _, t := range c.accessGrants[networkUID] {
		if t.gatewayPeer != owner {
			continue
		}
		virtual, ok := c.accessGrantVirtualAddrLocked(networkUID, owner, t.realAddr)
		if ok && virtual == dest {
			return true
		}
	}
	return false
}

// appendAccessGrantACLLocked expands allowed users to the devices currently joined
// to the network and appends the rules for grants owned by owner. It emits the
// virtual destination always and the real /32 when the owner advertises
// access grant-real-v1 and the real-access grant switch allows it.
func (c *Controller) appendAccessGrantACLLocked(networkUID uint64, owner peer.ID, resp *protocol.OverlayGatewaySyncResponse) {
	grants := c.accessGrants[networkUID]
	if len(grants) == 0 {
		return
	}
	ownerGateway := c.gatewayLocked(networkUID, owner)
	if ownerGateway == nil {
		return
	}
	devicesByUser := make(map[uint64][]uint64)
	for _, binding := range c.clients {
		if binding.peerID == "" || binding.userID == 0 || !slices.Contains(binding.networks, networkUID) {
			continue
		}
		devicesByUser[binding.userID] = append(devicesByUser[binding.userID], binding.deviceID)
	}
	realAccess := c.accessGrantRealAllowedLocked(ownerGateway)
	for _, t := range grants {
		if !t.enabled || t.gatewayPeer != owner {
			continue
		}
		virtual, ok := c.accessGrantVirtualAddrLocked(networkUID, owner, t.realAddr)
		if !ok {
			continue
		}
		devices := make([]uint64, 0)
		for _, userID := range t.allowedUsers {
			devices = append(devices, devicesByUser[userID]...)
		}
		sort.Slice(devices, func(i, j int) bool { return devices[i] < devices[j] })
		devices = slices.Compact(devices)
		if len(devices) == 0 {
			// A access grant with no currently joined authorized device is denied.
			continue
		}
		dests := []string{netip.PrefixFrom(virtual, 32).String()}
		if realAccess {
			dests = append(dests, netip.PrefixFrom(t.realAddr, 32).String())
		}
		for _, dest := range dests {
			for _, permission := range t.permissions {
				resp.Acl = append(resp.Acl, &protocol.OverlayAclRule{
					NetworkUid: networkUID,
					DeviceIds:  slices.Clone(devices),
					DestPrefix: dest,
					Protocol:   permission.Protocol,
					Ports:      permission.Ports,
					Action:     string(overlayacl.ActionAllow),
					Enabled:    true,
					Revision:   c.revision,
				})
			}
		}
	}
}

// gatewayAccessGrantsLocked returns the enabled access grant digest owned by one site.
// The gateway uses it for session-level destination admission; nftables
// remains the enforcement point.
func (c *Controller) gatewayAccessGrantsLocked(networkUID uint64, owner peer.ID) []*protocol.OverlayGatewayAccessGrant {
	grants := append([]*accessGrant(nil), c.accessGrants[networkUID]...)
	sort.Slice(grants, func(i, j int) bool { return grants[i].id < grants[j].id })
	var out []*protocol.OverlayGatewayAccessGrant
	for _, t := range grants {
		if !t.enabled || t.gatewayPeer != owner {
			continue
		}
		virtual, ok := c.accessGrantVirtualAddrLocked(networkUID, owner, t.realAddr)
		if !ok {
			continue
		}
		out = append(out, &protocol.OverlayGatewayAccessGrant{
			Id:             t.id,
			RealAddress:    t.realAddr.String(),
			VirtualAddress: virtual.String(),
			Enabled:        true,
		})
	}
	return out
}
