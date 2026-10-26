package overlayapi

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	ma "github.com/multiformats/go-multiaddr"

	"github.com/lanmusec/teleporter/center/internal/overlay"
	protocol "github.com/lanmusec/teleporter/proto"
	"github.com/lanmusec/teleporter/shared/overlayacl"
)

const stateVersion = 3

// State is the persisted overlay control-plane snapshot. It intentionally
// excludes transport/audit buffers: gateways and clients re-sync, while audit
// retention is owned by the central audit store.
type State struct {
	Version           int                `json:"version"`
	Revision          uint64             `json:"revision"`
	Gateways          []GatewayState     `json:"gateways"`
	Clients           []ClientState      `json:"clients"`
	ACL               []ACLState         `json:"acl,omitempty"`
	NextACLID         uint64             `json:"next_acl_id,omitempty"`
	AccessGrants      []AccessGrantState `json:"access_grants,omitempty"`
	NextAccessGrantID uint64             `json:"next_access_grant_id,omitempty"`
}

// AccessGrantState is the persisted administrator access grant. Virtual
// addresses are derived from the restored gateway mappings, not persisted.
// LastConflict/LastRecommendedMode are diagnostic snapshots only; Restore
// recomputes them from the current sites and access grants.
type AccessGrantState struct {
	ID                  uint64                  `json:"id"`
	NetworkUID          uint64                  `json:"network_uid"`
	Name                string                  `json:"name,omitempty"`
	RealPrefix          string                  `json:"real_prefix"`
	GatewayPeerID       string                  `json:"gateway_peer_id,omitempty"`
	AllowedUserIDs      []uint64                `json:"allowed_user_ids"`
	Permissions         []AccessGrantPermission `json:"permissions"`
	Enabled             bool                    `json:"enabled"`
	LastConflict        bool                    `json:"last_conflict,omitempty"`
	LastRecommendedMode string                  `json:"last_recommended_mode,omitempty"`
}

// ACLState is the persisted form of protocol.OverlayAclRule. The network UID is
// explicit so startup/global rules survive as well.
type ACLState struct {
	ID         uint64   `json:"id"`
	NetworkUID uint64   `json:"network_uid"`
	DeviceIDs  []uint64 `json:"device_ids,omitempty"`
	SrcPrefix  string   `json:"src_prefix,omitempty"`
	DestPrefix string   `json:"dest_prefix"`
	Protocol   string   `json:"protocol,omitempty"`
	Ports      string   `json:"ports,omitempty"`
	Action     string   `json:"action"`
	Enabled    bool     `json:"enabled"`
	Revision   uint64   `json:"revision,omitempty"`
	Priority   uint32   `json:"priority,omitempty"`
	NotBefore  int64    `json:"not_before,omitempty"`
	NotAfter   int64    `json:"not_after,omitempty"`
}

type GatewayState struct {
	NetworkUID           uint64        `json:"network_uid"`
	PeerID               string        `json:"peer_id"`
	Region               string        `json:"region,omitempty"`
	Addrs                []string      `json:"addrs,omitempty"`
	RelayAddrs           []string      `json:"relay_addrs,omitempty"`
	Capabilities         []string      `json:"capabilities,omitempty"`
	OverlayEnabled       bool          `json:"overlay_enabled"`
	ForwardMode          string        `json:"forward_mode,omitempty"`
	Prefixes             []PrefixState `json:"prefixes"`
	AllowedRealAddresses []string      `json:"allowed_real_addresses,omitempty"`
	// PrefixModes and ConflictGroups are a diagnostic snapshot. Restore
	// recomputes them from Prefixes and the site table.
	PrefixModes    map[string]string `json:"prefix_modes,omitempty"`
	ConflictGroups map[string]string `json:"conflict_groups,omitempty"`
	LastSeenUnix   int64             `json:"last_seen_unix"`
}

type PrefixState struct {
	RealPrefix    string `json:"real_prefix"`
	VirtualPrefix string `json:"virtual_prefix"`
}

type ClientState struct {
	DeviceID     uint64   `json:"device_id"`
	UserID       uint64   `json:"user_id,omitempty"`
	PeerID       string   `json:"peer_id"`
	VirtualIP    string   `json:"virtual_ip"`
	Networks     []uint64 `json:"networks"`
	Platform     string   `json:"platform,omitempty"`
	AppVersion   string   `json:"app_version,omitempty"`
	LastGateway  string   `json:"last_gateway,omitempty"`
	LastRelay    string   `json:"last_relay,omitempty"`
	LastSeenUnix int64    `json:"last_seen_unix"`
}

// Snapshot serializes a consistent view of gateways, clients and revision.
// The caller decides where to persist it and how often.
func (c *Controller) Snapshot() ([]byte, uint64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	state := State{Version: stateVersion, Revision: c.revision}
	networks := make([]uint64, 0, len(c.gateways))
	for networkUID := range c.gateways {
		networks = append(networks, networkUID)
	}
	sort.Slice(networks, func(i, j int) bool { return networks[i] < networks[j] })
	for _, networkUID := range networks {
		modes := c.sitePrefixModesLocked(networkUID)
		modesByPeer := make(map[peer.ID][]sitePrefixMode)
		for _, mode := range modes {
			modesByPeer[mode.peer] = append(modesByPeer[mode.peer], mode)
		}
		for _, gw := range c.networkGatewaysLocked(networkUID) {
			snapshot := GatewayState{
				NetworkUID:     gw.networkUID,
				PeerID:         gw.peerID.String(),
				Region:         gw.region,
				Addrs:          append([]string(nil), gw.addrs...),
				RelayAddrs:     append([]string(nil), gw.relayAddrs...),
				Capabilities:   append([]string(nil), gw.capabilities...),
				OverlayEnabled: gw.overlayEnabled,
				ForwardMode:    gw.forwardMode,
				LastSeenUnix:   unixOrZero(gw.lastSeen),
			}
			for _, real := range sortedReals(gw.prefixes) {
				snapshot.Prefixes = append(snapshot.Prefixes, PrefixState{
					RealPrefix:    real.String(),
					VirtualPrefix: gw.prefixes[real].String(),
				})
			}
			for _, mode := range modesByPeer[gw.peerID] {
				if snapshot.PrefixModes == nil {
					snapshot.PrefixModes = make(map[string]string)
				}
				snapshot.PrefixModes[mode.real.String()] = mode.mode
				if mode.conflictGroup != "" {
					if snapshot.ConflictGroups == nil {
						snapshot.ConflictGroups = make(map[string]string)
					}
					snapshot.ConflictGroups[mode.real.String()] = mode.conflictGroup
				}
			}
			for _, addr := range gw.allowedRealAddresses {
				snapshot.AllowedRealAddresses = append(snapshot.AllowedRealAddresses, addr.String())
			}
			state.Gateways = append(state.Gateways, snapshot)
		}
	}

	deviceIDs := make([]uint64, 0, len(c.clients))
	for deviceID := range c.clients {
		deviceIDs = append(deviceIDs, deviceID)
	}
	sort.Slice(deviceIDs, func(i, j int) bool { return deviceIDs[i] < deviceIDs[j] })
	for _, deviceID := range deviceIDs {
		binding := c.clients[deviceID]
		snapshot := ClientState{
			DeviceID:     binding.deviceID,
			UserID:       binding.userID,
			PeerID:       binding.peerID.String(),
			VirtualIP:    binding.virtualIP.String(),
			Networks:     append([]uint64(nil), binding.networks...),
			Platform:     binding.platform,
			AppVersion:   binding.appVersion,
			LastGateway:  binding.lastGateway.String(),
			LastRelay:    binding.lastRelay,
			LastSeenUnix: unixOrZero(binding.lastSeen),
		}
		state.Clients = append(state.Clients, snapshot)
	}

	grantNetworks := make([]uint64, 0, len(c.accessGrants))
	for networkUID := range c.accessGrants {
		grantNetworks = append(grantNetworks, networkUID)
	}
	sort.Slice(grantNetworks, func(i, j int) bool { return grantNetworks[i] < grantNetworks[j] })
	for _, networkUID := range grantNetworks {
		grants := append([]*accessGrant(nil), c.accessGrants[networkUID]...)
		sort.Slice(grants, func(i, j int) bool { return grants[i].id < grants[j].id })
		conflicts := c.conflictingAccessGrantIDsLocked(networkUID, grants)
		for _, entry := range grants {
			view := c.accessGrantViewLocked(networkUID, entry, conflicts[entry.id])
			state.AccessGrants = append(state.AccessGrants, AccessGrantState{
				ID:                  entry.id,
				NetworkUID:          entry.networkUID,
				Name:                entry.name,
				RealPrefix:          netip.PrefixFrom(entry.realAddr, 32).String(),
				GatewayPeerID:       entry.gatewayPeer.String(),
				AllowedUserIDs:      slices.Clone(entry.allowedUsers),
				Permissions:         cloneAccessGrantPermissions(entry.permissions),
				Enabled:             entry.enabled,
				LastConflict:        view.Conflict,
				LastRecommendedMode: view.RecommendedMode,
			})
		}
	}
	state.NextAccessGrantID = c.nextAccessGrantID

	aclRules := append([]*protocol.OverlayAclRule(nil), c.baseACL...)
	sort.Slice(aclRules, func(i, j int) bool {
		if aclRules[i].GetNetworkUid() != aclRules[j].GetNetworkUid() {
			return aclRules[i].GetNetworkUid() < aclRules[j].GetNetworkUid()
		}
		return aclRules[i].GetId() < aclRules[j].GetId()
	})
	for _, rule := range aclRules {
		state.ACL = append(state.ACL, ACLState{
			ID:         rule.GetId(),
			NetworkUID: rule.GetNetworkUid(),
			DeviceIDs:  append([]uint64(nil), rule.GetDeviceIds()...),
			SrcPrefix:  rule.GetSrcPrefix(),
			DestPrefix: rule.GetDestPrefix(),
			Protocol:   rule.GetProtocol(),
			Ports:      rule.GetPorts(),
			Action:     rule.GetAction(),
			Enabled:    rule.GetEnabled(),
			Revision:   rule.GetRevision(),
			Priority:   rule.GetPriority(),
			NotBefore:  rule.GetNotBefore(),
			NotAfter:   rule.GetNotAfter(),
		})
	}
	state.NextACLID = c.nextACLID

	data, err := json.MarshalIndent(&state, "", "  ")
	if err != nil {
		return nil, 0, fmt.Errorf("overlay state: marshal: %w", err)
	}
	return data, c.revision, nil
}

// Restore rehydrates a controller from Snapshot output. It must run before the
// controller serves traffic (the maps must be empty); reservations are rolled
// back if validation fails, so a failed restore leaves the pools unchanged.
func (c *Controller) Restore(data []byte) error {
	// Read the version before strict decoding: old snapshots must fail with an
	// actionable migration error instead of a generic unknown-field error.
	var header struct {
		Version int `json:"version"`
	}
	headerDecoder := json.NewDecoder(bytes.NewReader(data))
	if err := headerDecoder.Decode(&header); err != nil {
		return fmt.Errorf("overlay state: %w", err)
	}
	var extra any
	if err := headerDecoder.Decode(&extra); err != io.EOF {
		return fmt.Errorf("overlay state: trailing data")
	}
	if header.Version != stateVersion {
		return fmt.Errorf("overlay state: unsupported version %d (need %d): run store migration 0022 with the matching tcenter",
			header.Version, stateVersion)
	}
	var state State
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&state); err != nil {
		return fmt.Errorf("overlay state: version %d: %w", header.Version, err)
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.gateways) != 0 || len(c.clients) != 0 {
		return errors.New("overlay state: restore requires an empty controller")
	}

	gateways := make(map[uint64]map[peer.ID]*gateway, len(state.Gateways))
	clients := make(map[uint64]*clientBinding, len(state.Clients))
	var reservedSegments []netip.Prefix
	var reservedClients []netip.Addr
	fail := func(err error) error {
		for _, segment := range reservedSegments {
			_ = c.pools.ReleaseNetworkSegment(segment)
		}
		for _, addr := range reservedClients {
			_ = c.pools.ReleaseClient(addr)
		}
		return err
	}

	for i, snapshot := range state.Gateways {
		if snapshot.NetworkUID == 0 {
			return fail(fmt.Errorf("overlay state: gateway %d has no network_uid", i+1))
		}
		peerID, err := peer.Decode(snapshot.PeerID)
		if err != nil {
			return fail(fmt.Errorf("overlay state: gateway network %d peer %q: %w",
				snapshot.NetworkUID, snapshot.PeerID, err))
		}
		byPeer := gateways[snapshot.NetworkUID]
		if byPeer == nil {
			byPeer = make(map[peer.ID]*gateway)
			gateways[snapshot.NetworkUID] = byPeer
		}
		if _, exists := byPeer[peerID]; exists {
			return fail(fmt.Errorf("overlay state: duplicate gateway peer %s in network %d",
				peerID, snapshot.NetworkUID))
		}
		for _, value := range append(append([]string(nil), snapshot.Addrs...), snapshot.RelayAddrs...) {
			if _, err := ma.NewMultiaddr(value); err != nil {
				return fail(fmt.Errorf("overlay state: gateway network %d addr %q: %w",
					snapshot.NetworkUID, value, err))
			}
		}
		rawReals := make([]string, 0, len(snapshot.Prefixes))
		virtuals := make(map[netip.Prefix]netip.Prefix, len(snapshot.Prefixes))
		for _, pair := range snapshot.Prefixes {
			real, err := netip.ParsePrefix(pair.RealPrefix)
			if err != nil {
				return fail(fmt.Errorf("overlay state: gateway network %d real %q: %w",
					snapshot.NetworkUID, pair.RealPrefix, err))
			}
			rawReals = append(rawReals, pair.RealPrefix)
			virtual, err := netip.ParsePrefix(pair.VirtualPrefix)
			if err != nil {
				return fail(fmt.Errorf("overlay state: gateway network %d virtual %q: %w",
					snapshot.NetworkUID, pair.VirtualPrefix, err))
			}
			if !virtual.Addr().Is4() || virtual.Bits() != real.Bits() {
				return fail(fmt.Errorf("overlay state: network %d mapping %s -> %s has invalid masks",
					snapshot.NetworkUID, real, virtual))
			}
			if _, err := overlay.MapPrefix(real, virtual); err != nil {
				return fail(fmt.Errorf("overlay state: network %d mapping %s -> %s: %w",
					snapshot.NetworkUID, real, virtual, err))
			}
			if err := c.pools.ReserveNetworkSegment(virtual); err != nil {
				return fail(fmt.Errorf("overlay state: network %d virtual %s: %w",
					snapshot.NetworkUID, virtual, err))
			}
			reservedSegments = append(reservedSegments, virtual.Masked())
			virtuals[real.Masked()] = virtual.Masked()
		}
		sorted, err := parseRealPrefixes(rawReals)
		if err != nil {
			return fail(fmt.Errorf("overlay state: gateway network %d prefixes: %w", snapshot.NetworkUID, err))
		}
		for _, real := range sorted {
			if err := validateSiteRealPrefix(real); err != nil {
				return fail(fmt.Errorf("overlay state: gateway network %d: %w", snapshot.NetworkUID, err))
			}
			if real.Overlaps(c.pools.Overlay()) ||
				real.Overlaps(c.pools.Clients()) ||
				real.Overlaps(c.pools.Networks()) {
				return fail(fmt.Errorf("overlay state: gateway network %d real prefix %s overlaps the overlay pool",
					snapshot.NetworkUID, real))
			}
		}
		allowedRealAddresses, err := parseAllowedRealAddresses(snapshot.AllowedRealAddresses, sorted)
		if err != nil {
			return fail(fmt.Errorf("overlay state: gateway network %d allowed real addresses: %w", snapshot.NetworkUID, err))
		}
		capabilities, err := normalizeCapabilities(snapshot.Capabilities)
		if err != nil {
			return fail(fmt.Errorf("overlay state: gateway network %d capabilities: %w", snapshot.NetworkUID, err))
		}
		forward := snapshot.ForwardMode
		if forward == "" {
			forward = "nat"
		}
		if forward != "nat" {
			return fail(fmt.Errorf("overlay state: gateway network %d forward_mode %q", snapshot.NetworkUID, forward))
		}
		// A center restart must not expire every site while gateways are still
		// reconnecting. Keep the restored mappings but treat the snapshot time
		// as now so each site gets one full lease to resume register/sync.
		lastSeen := c.now()
		byPeer[peerID] = &gateway{
			networkUID:           snapshot.NetworkUID,
			peerID:               peerID,
			region:               snapshot.Region,
			addrs:                append([]string(nil), snapshot.Addrs...),
			relayAddrs:           append([]string(nil), snapshot.RelayAddrs...),
			capabilities:         capabilities,
			overlayEnabled:       snapshot.OverlayEnabled,
			forwardMode:          forward,
			prefixes:             virtuals,
			allowedRealAddresses: allowedRealAddresses,
			lastSeen:             lastSeen,
		}
	}

	for i, snapshot := range state.Clients {
		if snapshot.DeviceID == 0 {
			return fail(fmt.Errorf("overlay state: client %d has no device_id", i+1))
		}
		if _, exists := clients[snapshot.DeviceID]; exists {
			return fail(fmt.Errorf("overlay state: duplicate device %d", snapshot.DeviceID))
		}
		peerID, err := peer.Decode(snapshot.PeerID)
		if err != nil {
			return fail(fmt.Errorf("overlay state: device %d peer %q: %w",
				snapshot.DeviceID, snapshot.PeerID, err))
		}
		vip, err := netip.ParseAddr(snapshot.VirtualIP)
		if err != nil || !vip.Is4() {
			return fail(fmt.Errorf("overlay state: device %d virtual_ip %q", snapshot.DeviceID, snapshot.VirtualIP))
		}
		if err := c.pools.ReserveClient(vip); err != nil {
			return fail(fmt.Errorf("overlay state: device %d virtual_ip %s: %w",
				snapshot.DeviceID, vip, err))
		}
		reservedClients = append(reservedClients, vip.Unmap())
		lastSeen := time.Unix(snapshot.LastSeenUnix, 0)
		if snapshot.LastSeenUnix <= 0 {
			lastSeen = c.now()
		}
		binding := &clientBinding{
			deviceID:   snapshot.DeviceID,
			userID:     snapshot.UserID,
			peerID:     peerID,
			virtualIP:  vip.Unmap(),
			networks:   normalizeNetworks(snapshot.Networks),
			platform:   snapshot.Platform,
			appVersion: snapshot.AppVersion,
			lastRelay:  snapshot.LastRelay,
			lastSeen:   lastSeen,
		}
		if snapshot.LastGateway != "" {
			gatewayPeer, err := peer.Decode(snapshot.LastGateway)
			if err != nil {
				return fail(fmt.Errorf("overlay state: device %d last_gateway %q: %w",
					snapshot.DeviceID, snapshot.LastGateway, err))
			}
			binding.lastGateway = gatewayPeer
		}
		clients[snapshot.DeviceID] = binding
	}

	nextACLID := state.NextACLID
	if nextACLID == 0 {
		nextACLID = 1
	}
	seenACLIDs := make(map[uint64]struct{}, len(state.ACL))
	acl := make([]*protocol.OverlayAclRule, 0, len(state.ACL))
	for i, snapshot := range state.ACL {
		rule := &protocol.OverlayAclRule{
			Id:         snapshot.ID,
			NetworkUid: snapshot.NetworkUID,
			DeviceIds:  append([]uint64(nil), snapshot.DeviceIDs...),
			SrcPrefix:  snapshot.SrcPrefix,
			DestPrefix: snapshot.DestPrefix,
			Protocol:   snapshot.Protocol,
			Ports:      snapshot.Ports,
			Action:     snapshot.Action,
			Enabled:    snapshot.Enabled,
			Revision:   snapshot.Revision,
			Priority:   snapshot.Priority,
			NotBefore:  snapshot.NotBefore,
			NotAfter:   snapshot.NotAfter,
		}
		if err := overlayacl.ValidateRule(rule); err != nil {
			return fail(fmt.Errorf("overlay state: ACL rule %d: %w", i+1, err))
		}
		if rule.Id == 0 {
			rule.Id = nextACLID
			nextACLID++
		} else {
			if _, duplicate := seenACLIDs[rule.Id]; duplicate {
				return fail(fmt.Errorf("overlay state: duplicate ACL rule id %d", rule.Id))
			}
			if rule.Id >= nextACLID {
				nextACLID = rule.Id + 1
			}
		}
		seenACLIDs[rule.Id] = struct{}{}
		acl = append(acl, rule)
	}

	nextAccessGrantID := state.NextAccessGrantID
	if nextAccessGrantID == 0 {
		nextAccessGrantID = 1
	}
	seenGrantIDs := make(map[uint64]struct{}, len(state.AccessGrants))
	seenGrantKeys := make(map[uint64]map[accessGrantKey]struct{})
	grants := make(map[uint64][]*accessGrant)
	for i, snapshot := range state.AccessGrants {
		if snapshot.NetworkUID == 0 {
			return fail(fmt.Errorf("overlay state: access grant %d has no network_uid", i+1))
		}
		// Snapshots written before access grant names were introduced have no name.
		// Keep them usable with a stable display name; new API writes require a
		// non-empty name.
		rawName := strings.TrimSpace(snapshot.Name)
		nameForNormalize := rawName
		if nameForNormalize == "" {
			nameForNormalize = "access grant"
		}
		normalized, err := normalizeAccessGrant(AccessGrantSpec{
			Name:           nameForNormalize,
			RealPrefix:     snapshot.RealPrefix,
			GatewayPeerID:  snapshot.GatewayPeerID,
			AllowedUserIDs: snapshot.AllowedUserIDs,
			Permissions:    snapshot.Permissions,
			Enabled:        snapshot.Enabled,
		})
		if err != nil {
			return fail(fmt.Errorf("overlay state: access grant %d: %w", i+1, err))
		}
		if normalized.realAddr.IsMulticast() || normalized.realAddr.IsUnspecified() ||
			normalized.realAddr.IsLoopback() || normalized.realAddr.IsLinkLocalUnicast() ||
			normalized.realAddr.IsLinkLocalMulticast() {
			return fail(fmt.Errorf("overlay state: access grant %d real address %s is not routable",
				i+1, normalized.realAddr))
		}
		if c.pools.Overlay().Contains(normalized.realAddr) {
			return fail(fmt.Errorf("overlay state: access grant %d real address %s is inside the overlay pool",
				i+1, normalized.realAddr))
		}
		owner := restoredAccessGrantOwner(gateways[snapshot.NetworkUID], normalized.gatewayPeer, normalized.realAddr)
		normalized.gatewayPeer = owner
		keys := seenGrantKeys[snapshot.NetworkUID]
		if keys == nil {
			keys = make(map[accessGrantKey]struct{})
			seenGrantKeys[snapshot.NetworkUID] = keys
		}
		key := accessGrantKey{gatewayPeer: owner, addr: normalized.realAddr}
		if _, exists := keys[key]; exists {
			return fail(fmt.Errorf("overlay state: access grant %d duplicates %s for gateway %q",
				i+1, normalized.realAddr, owner))
		}
		keys[key] = struct{}{}
		id := snapshot.ID
		if id == 0 {
			for {
				if _, used := seenGrantIDs[nextAccessGrantID]; !used {
					break
				}
				nextAccessGrantID++
			}
			id = nextAccessGrantID
			nextAccessGrantID++
		} else {
			if _, used := seenGrantIDs[id]; used {
				return fail(fmt.Errorf("overlay state: duplicate access grant id %d", id))
			}
			if id >= nextAccessGrantID {
				nextAccessGrantID = id + 1
			}
		}
		seenGrantIDs[id] = struct{}{}
		name := normalized.name
		if rawName == "" {
			name = fmt.Sprintf("Access grant #%d", id)
		}
		grants[snapshot.NetworkUID] = append(grants[snapshot.NetworkUID], &accessGrant{
			id:           id,
			name:         name,
			networkUID:   snapshot.NetworkUID,
			gatewayPeer:  owner,
			realAddr:     normalized.realAddr,
			allowedUsers: slices.Clone(normalized.allowedUsers),
			permissions:  cloneAccessGrantPermissions(normalized.permissions),
			enabled:      normalized.enabled,
		})
	}
	for networkUID := range grants {
		sort.Slice(grants[networkUID], func(i, j int) bool {
			return grants[networkUID][i].id < grants[networkUID][j].id
		})
	}

	c.gateways = gateways
	c.clients = clients
	c.baseACL = acl
	c.nextACLID = nextACLID
	c.accessGrants = grants
	c.nextAccessGrantID = nextAccessGrantID
	c.revision = state.Revision
	if c.revision == 0 {
		c.revision = 1
	}
	return nil
}

func unixOrZero(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.Unix()
}

// restoredAccessGrantOwner resolves a saved access grant to an owner site.
// snapshots have no owner, so a unique covering site is inferred. Missing,
// ambiguous or mismatched owners are preserved as "no available owner" so the
// access grant stays configured but unusable instead of blocking the whole restore.
func restoredAccessGrantOwner(byPeer map[peer.ID]*gateway, owner peer.ID, addr netip.Addr) peer.ID {
	if owner != "" {
		return owner
	}
	var inferred peer.ID
	for _, gw := range byPeer {
		if _, _, ok := gatewayPrefixForAddr(gw, addr); !ok {
			continue
		}
		if inferred != "" {
			return ""
		}
		inferred = gw.peerID
	}
	return inferred
}
