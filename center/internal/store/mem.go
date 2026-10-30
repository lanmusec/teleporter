package store

import (
	"context"
	"sort"
	"strings"
	"sync"
	"time"
)

// Mem is the in-memory implementation. It enforces the same business
// invariants as Postgres (uniqueness, owner existence, globally unique network
// slug, last-admin, atomic invite redemption, etc.); referential integrity that
// Postgres provides via foreign keys is checked explicitly in Mem.
type Mem struct {
	mu             sync.RWMutex
	networks       map[uint64]Network // uid → network
	nextNetworkUID uint64
	nodes          map[string]Node
	relays         map[string]Relay
	devices        map[uint64]ClientDevice
	nextDevice     uint64
	deviceEpoch    uint64
	revision       uint64

	overlayState    []byte
	overlayRevision uint64

	invites   map[string]*memGatewayInvite // id → invite
	inviteIdx map[string]*memGatewayInvite // string(secretHash) → invite (same record pointer)
	known     map[string]KnownPeer

	relayConfig *RelayConfig // nil = no row/system default

	users          map[uint64]User
	nextUser       uint64
	networkMembers map[uint64]map[uint64]NetworkMember // networkUID → userID → member

	audit          []AuditEvent
	nextAudit      uint64
	auditHead      memAuditHead
	auditHeadKnown bool
	auditOutbox    []*memAuditOutbox
	nextOutbox     uint64
}

// memAuditHead is the in-memory chain head.
type memAuditHead struct {
	lastHash    []byte
	lastSeq     int64
	hashVersion int
}

// memAuditOutbox is a pending-chain event (payload is the normalized copy taken at AppendAuditOutbox time).
type memAuditOutbox struct {
	id        uint64
	payload   AuditEvent
	processed bool
	attempts  int
	lastError string
}

type memGatewayInvite struct {
	inv  GatewayInvite
	hash string
}

func NewMem() *Mem {
	return &Mem{
		networks:       make(map[uint64]Network),
		nodes:          make(map[string]Node),
		relays:         make(map[string]Relay),
		devices:        make(map[uint64]ClientDevice),
		nextDevice:     1,
		invites:        make(map[string]*memGatewayInvite),
		inviteIdx:      make(map[string]*memGatewayInvite),
		known:          make(map[string]KnownPeer),
		users:          make(map[uint64]User),
		networkMembers: make(map[uint64]map[uint64]NetworkMember),
	}
}

// —— Networks ——

func (m *Mem) CreateNetwork(_ context.Context, n Network) error {
	if n.OwnerUserID == 0 || n.ID == "" {
		return ErrInvalidArgument
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.users[n.OwnerUserID]; !ok {
		return ErrNotFound
	}
	for _, e := range m.networks {
		if e.ID == n.ID {
			return ErrExists
		}
	}
	return m.insertNetworkLocked(n)
}

func (m *Mem) insertNetworkLocked(n Network) error {
	m.nextNetworkUID++
	n.UID = m.nextNetworkUID
	if n.CreatedAt.IsZero() {
		n.CreatedAt = time.Now()
	}
	m.networks[n.UID] = n
	return nil
}

func (m *Mem) GetNetworkByUID(_ context.Context, uid uint64) (Network, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	n, ok := m.networks[uid]
	if !ok {
		return Network{}, ErrNotFound
	}
	return n, nil
}

func (m *Mem) GetNetworkByID(_ context.Context, id string) (Network, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, n := range m.networks {
		if n.ID == id {
			return n, nil
		}
	}
	return Network{}, ErrNotFound
}

func (m *Mem) ListNetworksForUser(_ context.Context, userID uint64) ([]Network, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]Network, 0)
	for uid, n := range m.networks {
		if n.OwnerUserID == userID {
			out = append(out, n)
			continue
		}
		if _, ok := m.networkMembers[uid][userID]; ok {
			out = append(out, n)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].UID < out[j].UID })
	return out, nil
}

func (m *Mem) ListNetworks(_ context.Context) ([]Network, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]Network, 0, len(m.networks))
	for _, n := range m.networks {
		out = append(out, n)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].UID < out[j].UID })
	return out, nil
}

func (m *Mem) DeleteNetwork(_ context.Context, uid uint64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.networks[uid]; !ok {
		return ErrNotFound
	}
	m.deleteNetworkLocked(uid)
	return nil
}

// deleteNetworkLocked deletes a network along with its nodes/invites/known_peers/members
// (caller holds the write lock).
func (m *Mem) deleteNetworkLocked(uid uint64) {
	delete(m.networks, uid)
	for id, n := range m.nodes {
		if n.NetworkUID == uid {
			delete(m.nodes, id)
		}
	}
	for id, mi := range m.invites {
		if mi.inv.NetworkUID == uid {
			delete(m.invites, id)
			delete(m.inviteIdx, mi.hash)
		}
	}
	for id, k := range m.known {
		if k.NetworkUID == uid {
			delete(m.known, id)
		}
	}
	delete(m.networkMembers, uid)
	m.revision++
}

// —— Network read-only members ——

func (m *Mem) ListNetworkMembers(_ context.Context, networkUID uint64) ([]NetworkMember, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if _, ok := m.networks[networkUID]; !ok {
		return nil, ErrNotFound
	}
	out := make([]NetworkMember, 0, len(m.networkMembers[networkUID]))
	for _, mem := range m.networkMembers[networkUID] {
		if u, ok := m.users[mem.UserID]; ok {
			mem.Username = u.Username
		}
		out = append(out, mem)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].UserID < out[j].UserID })
	return out, nil
}

func (m *Mem) GetNetworkMember(_ context.Context, networkUID, userID uint64) (NetworkMember, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if _, ok := m.networks[networkUID]; !ok {
		return NetworkMember{}, ErrNotFound
	}
	mem, ok := m.networkMembers[networkUID][userID]
	if !ok {
		return NetworkMember{}, ErrNotFound
	}
	if u, ok := m.users[mem.UserID]; ok {
		mem.Username = u.Username
	}
	return mem, nil
}

func (m *Mem) AddNetworkMember(_ context.Context, networkUID, userID, addedBy uint64) error {
	if networkUID == 0 || userID == 0 {
		return ErrInvalidArgument
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.networks[networkUID]; !ok {
		return ErrNotFound
	}
	u, ok := m.users[userID]
	if !ok {
		return ErrNotFound
	}
	if u.Disabled {
		return ErrUserDisabled
	}
	if addedBy != 0 {
		if _, ok := m.users[addedBy]; !ok {
			return ErrNotFound
		}
	}
	if _, ok := m.networkMembers[networkUID][userID]; ok {
		return ErrExists
	}
	if m.networkMembers[networkUID] == nil {
		m.networkMembers[networkUID] = make(map[uint64]NetworkMember)
	}
	m.networkMembers[networkUID][userID] = NetworkMember{
		NetworkUID: networkUID, UserID: userID, AddedBy: addedBy, AddedAt: time.Now(),
	}
	return nil
}

func (m *Mem) RemoveNetworkMember(_ context.Context, networkUID, userID uint64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.networks[networkUID]; !ok {
		return ErrNotFound
	}
	if _, ok := m.networkMembers[networkUID][userID]; !ok {
		return ErrNotFound
	}
	delete(m.networkMembers[networkUID], userID)
	return nil
}

// —— Nodes / routing ——

func (m *Mem) PutNode(_ context.Context, n Node) (uint64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.nodes[n.PeerID] = cloneNode(n)
	m.revision++
	return m.revision, nil
}

func (m *Mem) TouchNodeSeen(_ context.Context, peerID string, lastSeen time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	n, ok := m.nodes[peerID]
	if !ok {
		return ErrNotFound
	}
	n.LastSeen = lastSeen
	m.nodes[peerID] = n
	return nil
}

func (m *Mem) ExpireNodes(_ context.Context, before time.Time) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var expired []string
	for id, n := range m.nodes {
		if n.LastSeen.Before(before) {
			expired = append(expired, id)
			delete(m.nodes, id)
		}
	}
	if len(expired) > 0 {
		m.revision++
		sort.Strings(expired)
	}
	return expired, nil
}

func (m *Mem) GetNode(_ context.Context, peerID string) (Node, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	n, ok := m.nodes[peerID]
	if !ok {
		return Node{}, ErrNotFound
	}
	return cloneNode(n), nil
}

func (m *Mem) ListNodes(_ context.Context) ([]Node, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]Node, 0, len(m.nodes))
	for _, n := range m.nodes {
		out = append(out, cloneNode(n))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].PeerID < out[j].PeerID })
	return out, nil
}

func (m *Mem) DeleteNode(_ context.Context, peerID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.nodes[peerID]; !ok {
		return ErrNotFound
	}
	delete(m.nodes, peerID)
	m.revision++
	return nil
}

func (m *Mem) Revision(_ context.Context) (uint64, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.revision, nil
}

func (m *Mem) Close() error { return nil }

func (m *Mem) PutRelay(_ context.Context, r Relay) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	r.Addrs = append([]string(nil), r.Addrs...)
	if old, ok := m.relays[r.PeerID]; ok {
		r.DisplayName = old.DisplayName
	}
	m.relays[r.PeerID] = r
	return nil
}

func (m *Mem) SetRelayDisplayName(_ context.Context, peerID, name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.relays[peerID]
	if !ok {
		return ErrNotFound
	}
	if name != "" {
		for id, other := range m.relays {
			if id != peerID && other.DisplayName != "" && strings.EqualFold(other.DisplayName, name) {
				return ErrNameConflict
			}
		}
	}
	r.DisplayName = name
	m.relays[peerID] = r
	return nil
}

func (m *Mem) ExpireRelays(_ context.Context, before time.Time) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var expired []string
	for id, r := range m.relays {
		if r.LastSeen.Before(before) {
			expired = append(expired, id)
			delete(m.relays, id)
		}
	}
	sort.Strings(expired)
	return expired, nil
}

func (m *Mem) ListRelays(_ context.Context) ([]Relay, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]Relay, 0, len(m.relays))
	for _, r := range m.relays {
		r.Addrs = append([]string(nil), r.Addrs...)
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].PeerID < out[j].PeerID })
	return out, nil
}

// —— PC client devices ——

func (m *Mem) CreateClientDevice(_ context.Context, d ClientDevice) (ClientDevice, error) {
	if d.UserID == 0 || d.PeerID == "" {
		return ClientDevice{}, ErrInvalidArgument
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.users[d.UserID]; !ok {
		return ClientDevice{}, ErrNotFound
	}
	for id, existing := range m.devices {
		if existing.UserID != d.UserID || existing.PeerID != d.PeerID {
			continue
		}
		if existing.Status == ClientDeviceRevoked {
			return ClientDevice{}, ErrDeviceRevoked
		}
		existing.Name = d.Name
		existing.Platform = d.Platform
		existing.LastSeenAt = time.Now()
		m.devices[id] = existing
		return cloneDevice(existing), nil
	}
	now := time.Now()
	d.ID = m.nextDevice
	m.nextDevice++
	d.Status = ClientDeviceActive
	d.CreatedAt = now
	d.LastSeenAt = now
	d.RevokedAt = nil
	m.devices[d.ID] = d
	return cloneDevice(d), nil
}

func (m *Mem) GetClientDeviceByUserPeer(_ context.Context, userID uint64, peerID string) (ClientDevice, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, d := range m.devices {
		if d.UserID == userID && d.PeerID == peerID {
			return cloneDevice(d), nil
		}
	}
	return ClientDevice{}, ErrNotFound
}

func (m *Mem) ListClientDevices(_ context.Context) ([]ClientDevice, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]ClientDevice, 0, len(m.devices))
	for _, d := range m.devices {
		out = append(out, cloneDevice(d))
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].LastSeenAt.Equal(out[j].LastSeenAt) {
			return out[i].LastSeenAt.After(out[j].LastSeenAt)
		}
		return out[i].ID > out[j].ID
	})
	return out, nil
}

func (m *Mem) ListClientDevicesByUser(_ context.Context, userID uint64) ([]ClientDevice, error) {
	all, err := m.ListClientDevices(context.Background())
	if err != nil {
		return nil, err
	}
	out := make([]ClientDevice, 0, len(all))
	for _, d := range all {
		if d.UserID == userID {
			out = append(out, d)
		}
	}
	return out, nil
}

func (m *Mem) RevokeClientDevice(_ context.Context, id uint64) (uint64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.devices[id]
	if !ok || d.Status == ClientDeviceRevoked {
		return 0, ErrNotFound
	}
	now := time.Now()
	d.Status = ClientDeviceRevoked
	d.RevokedAt = &now
	m.devices[id] = d
	m.deviceEpoch++
	m.revision++
	return m.deviceEpoch, nil
}

func (m *Mem) TouchClientDevice(_ context.Context, id uint64, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.devices[id]
	if !ok {
		return ErrNotFound
	}
	d.LastSeenAt = at
	m.devices[id] = d
	return nil
}

func (m *Mem) ListRevokedDeviceIDs(_ context.Context) ([]uint64, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []uint64
	for id, d := range m.devices {
		if d.Status == ClientDeviceRevoked {
			out = append(out, id)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out, nil
}

func (m *Mem) RevocationEpoch(_ context.Context) (uint64, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.deviceEpoch, nil
}

func cloneDevice(d ClientDevice) ClientDevice {
	if d.RevokedAt != nil {
		t := *d.RevokedAt
		d.RevokedAt = &t
	}
	return d
}

func cloneNode(n Node) Node {
	n.Addrs = append([]string(nil), n.Addrs...)
	n.RelayAddrs = append([]string(nil), n.RelayAddrs...)
	return n
}

// —— Admission: gateway invites and known_peers ——

func (m *Mem) CreateGatewayInvite(_ context.Context, inv GatewayInvite, secretHash []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.networks[inv.NetworkUID]; !ok {
		return ErrNotFound
	}
	now := time.Now()
	pending := 0
	for _, mi := range m.invites {
		if mi.inv.NetworkUID == inv.NetworkUID && mi.inv.ExpiresAt.After(now) {
			pending++
		}
	}
	if pending >= MaxPendingGatewayInvitesPerNetwork {
		return ErrGatewayInviteLimit
	}
	if inv.DisplayName != "" {
		// Match the Postgres unique index: unexpired invites not yet cleaned up still hold their names.
		for _, other := range m.invites {
			if other.inv.NetworkUID == inv.NetworkUID && other.inv.DisplayName != "" &&
				strings.EqualFold(other.inv.DisplayName, inv.DisplayName) {
				return ErrNameConflict
			}
		}
	}
	if _, ok := m.invites[inv.ID]; ok {
		return ErrExists
	}
	key := string(secretHash)
	if _, ok := m.inviteIdx[key]; ok {
		return ErrExists
	}
	if inv.CreatedAt.IsZero() {
		inv.CreatedAt = now
	}
	mi := &memGatewayInvite{inv: inv, hash: key}
	m.invites[inv.ID] = mi
	m.inviteIdx[key] = mi
	return nil
}

func (m *Mem) ListGatewayInvites(_ context.Context, networkUID uint64, now time.Time) ([]GatewayInvite, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]GatewayInvite, 0, len(m.invites))
	for _, mi := range m.invites {
		if mi.inv.NetworkUID != networkUID || !mi.inv.ExpiresAt.After(now) {
			continue
		}
		out = append(out, mi.inv)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.Before(out[j].CreatedAt)
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

func (m *Mem) DeleteGatewayInvite(_ context.Context, networkUID uint64, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	mi, ok := m.invites[id]
	if !ok || mi.inv.NetworkUID != networkUID {
		return ErrNotFound
	}
	delete(m.invites, id)
	delete(m.inviteIdx, mi.hash)
	return nil
}

func (m *Mem) RedeemGatewayInvite(_ context.Context, secretHash []byte, peerID string, now time.Time) (GatewayInviteRedemption, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	mi, ok := m.inviteIdx[string(secretHash)]
	if !ok {
		return GatewayInviteRedemption{}, ErrNotFound
	}
	if !now.Before(mi.inv.ExpiresAt) {
		return GatewayInviteRedemption{}, ErrGatewayInviteExpired
	}
	if existing, ok := m.known[peerID]; ok {
		if existing.NetworkUID == mi.inv.NetworkUID {
			return GatewayInviteRedemption{Invite: mi.inv, AlreadyEnrolled: true}, nil
		}
		return GatewayInviteRedemption{}, ErrPeerEnrolledElsewhere
	}
	if now.IsZero() {
		now = time.Now()
	}
	if mi.inv.DisplayName != "" {
		for id, other := range m.known {
			if id != peerID && other.NetworkUID == mi.inv.NetworkUID && other.DisplayName != "" &&
				strings.EqualFold(other.DisplayName, mi.inv.DisplayName) {
				return GatewayInviteRedemption{}, ErrNameConflict
			}
		}
	}
	m.known[peerID] = KnownPeer{
		PeerID:          peerID,
		NetworkUID:      mi.inv.NetworkUID,
		DisplayName:     mi.inv.DisplayName,
		FirstEnrolledAt: now.UTC(),
	}
	delete(m.invites, mi.inv.ID)
	delete(m.inviteIdx, mi.hash)
	return GatewayInviteRedemption{Invite: mi.inv}, nil
}

func (m *Mem) ExpireGatewayInvites(_ context.Context, now time.Time) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var n int64
	for id, mi := range m.invites {
		if !now.Before(mi.inv.ExpiresAt) {
			delete(m.invites, id)
			delete(m.inviteIdx, mi.hash)
			n++
		}
	}
	return n, nil
}

func (m *Mem) PutKnownPeer(_ context.Context, k KnownPeer) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if old, ok := m.known[k.PeerID]; ok {
		if old.NetworkUID != k.NetworkUID {
			return ErrPeerEnrolledElsewhere
		}
		if k.DisplayName != "" {
			if err := m.checkGatewayNameLocked(k.NetworkUID, k.PeerID, k.DisplayName); err != nil {
				return err
			}
			old.DisplayName = k.DisplayName
			m.known[k.PeerID] = old
		}
		return nil
	}
	if k.DisplayName != "" {
		if err := m.checkGatewayNameLocked(k.NetworkUID, k.PeerID, k.DisplayName); err != nil {
			return err
		}
	}
	if k.FirstEnrolledAt.IsZero() {
		k.FirstEnrolledAt = time.Now()
	}
	m.known[k.PeerID] = k
	return nil
}

func (m *Mem) SetGatewayDisplayName(_ context.Context, networkUID uint64, peerID, name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k, ok := m.known[peerID]
	if !ok || k.NetworkUID != networkUID {
		return ErrNotFound
	}
	if name != "" {
		if err := m.checkGatewayNameLocked(networkUID, peerID, name); err != nil {
			return err
		}
	}
	k.DisplayName = name
	m.known[peerID] = k
	return nil
}

func (m *Mem) checkGatewayNameLocked(networkUID uint64, peerID, name string) error {
	for id, other := range m.known {
		if id != peerID && other.NetworkUID == networkUID && other.DisplayName != "" &&
			strings.EqualFold(other.DisplayName, name) {
			return ErrNameConflict
		}
	}
	return nil
}

func (m *Mem) GetKnownPeer(_ context.Context, peerID string) (KnownPeer, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	k, ok := m.known[peerID]
	if !ok {
		return KnownPeer{}, ErrNotFound
	}
	return k, nil
}

func (m *Mem) DeleteKnownPeer(_ context.Context, peerID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.known[peerID]; !ok {
		return ErrNotFound
	}
	delete(m.known, peerID)
	return nil
}

func (m *Mem) ListKnownPeers(_ context.Context) ([]KnownPeer, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]KnownPeer, 0, len(m.known))
	for _, k := range m.known {
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].PeerID < out[j].PeerID })
	return out, nil
}

// —— Relay configuration ——

func (m *Mem) GetRelayConfig(_ context.Context) (RelayConfig, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.relayConfig == nil {
		return SystemDefaultRelayConfig(), nil
	}
	return *m.relayConfig, nil
}

func (m *Mem) UpdateRelayConfig(_ context.Context, cfg RelayConfig) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	c := cfg
	m.relayConfig = &c
	return nil
}

// —— Users ——

func (m *Mem) CreateUser(_ context.Context, u User) (uint64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.createUserLocked(u)
}

func (m *Mem) createUserLocked(u User) (uint64, error) {
	if u.Username == "" {
		return 0, ErrInvalidArgument
	}
	if u.Role == "" {
		u.Role = UserRoleUser
	}
	if !ValidUserRole(u.Role) {
		return 0, ErrInvalidArgument
	}
	for _, e := range m.users {
		if e.Username == u.Username {
			return 0, ErrExists
		}
	}
	m.nextUser++
	u.ID = m.nextUser
	if u.CreatedAt.IsZero() {
		u.CreatedAt = time.Now()
	}
	if u.UpdatedAt.IsZero() {
		u.UpdatedAt = u.CreatedAt
	}
	m.users[u.ID] = u
	return u.ID, nil
}

func (m *Mem) GetUserByID(_ context.Context, id uint64) (User, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	u, ok := m.users[id]
	if !ok {
		return User{}, ErrNotFound
	}
	return u, nil
}

func (m *Mem) GetUserByUsername(_ context.Context, username string) (User, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, u := range m.users {
		if u.Username == username {
			return u, nil
		}
	}
	return User{}, ErrNotFound
}

func (m *Mem) updateUser(id uint64, fn func(*User)) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[id]
	if !ok {
		return ErrNotFound
	}
	fn(&u)
	u.UpdatedAt = time.Now()
	m.users[id] = u
	return nil
}

func (m *Mem) SetUserPasswordHash(_ context.Context, id uint64, hash string) error {
	return m.updateUser(id, func(u *User) { u.PasswordHash = hash })
}

// countEnabledAdminsLocked counts enabled admins (caller must hold the lock).
func (m *Mem) countEnabledAdminsLocked(exclude uint64) int {
	n := 0
	for id, u := range m.users {
		if id == exclude || u.Disabled {
			continue
		}
		if u.Role == UserRoleAdmin {
			n++
		}
	}
	return n
}

func (m *Mem) SetUserDisabled(_ context.Context, id uint64, disabled bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[id]
	if !ok {
		return ErrNotFound
	}
	if disabled && !u.Disabled && u.Role == UserRoleAdmin && m.countEnabledAdminsLocked(id) == 0 {
		return ErrLastAdmin
	}
	u.Disabled = disabled
	u.UpdatedAt = time.Now()
	m.users[id] = u
	return nil
}

func (m *Mem) SetUserMustChangePassword(_ context.Context, id uint64, must bool) error {
	return m.updateUser(id, func(u *User) { u.MustChangePassword = must })
}

func (m *Mem) SetUserRole(_ context.Context, id uint64, role string) error {
	if !ValidUserRole(role) {
		return ErrInvalidArgument
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[id]
	if !ok {
		return ErrNotFound
	}
	if u.Role == role {
		return nil
	}
	if u.Role == UserRoleAdmin && !u.Disabled && m.countEnabledAdminsLocked(id) == 0 {
		return ErrLastAdmin
	}
	u.Role = role
	u.UpdatedAt = time.Now()
	m.users[id] = u
	return nil
}

func (m *Mem) CountEnabledAdmins(_ context.Context) (int, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.countEnabledAdminsLocked(0), nil
}

func (m *Mem) ListUsers(_ context.Context) ([]User, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]User, 0, len(m.users))
	for _, u := range m.users {
		out = append(out, u)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (m *Mem) TouchUserLogin(_ context.Context, id uint64, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[id]
	if !ok {
		return ErrNotFound
	}
	u.LastLoginAt = at
	m.users[id] = u
	return nil
}

// —— Audit (single global chain) ——

func (m *Mem) AppendAudit(_ context.Context, ev AuditEvent) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, err := m.appendAuditLocked(ev)
	return err
}

// appendAuditLocked chains serially under the write lock: seq+1, prev=chain head, hash=sha256(prev||canonical).
func (m *Mem) appendAuditLocked(ev AuditEvent) (AuditEvent, error) {
	ev = normalizeAuditEvent(ev)
	detail, err := cloneAuditDetail(ev.Detail)
	if err != nil {
		return AuditEvent{}, err
	}
	ev.Detail = detail

	var prev []byte
	seq := int64(1)
	if m.auditHeadKnown && m.auditHead.lastSeq > 0 {
		seq = m.auditHead.lastSeq + 1
		prev = normalizeHash(m.auditHead.lastHash)
	}
	ev.ChainSeq = seq
	ev.HashVersion = auditHashVersion
	ev.PrevHash = prev

	raw, err := auditRowsDetailRaw(ev)
	if err != nil {
		return AuditEvent{}, err
	}
	canonical, err := canonicalAuditBytes(ev, raw)
	if err != nil {
		return AuditEvent{}, err
	}
	ev.Hash = auditChainHash(prev, canonical)

	m.nextAudit++
	ev.ID = m.nextAudit
	ev.PrevHash = normalizeHash(ev.PrevHash)
	m.audit = append(m.audit, ev)
	m.auditHead = memAuditHead{lastHash: ev.Hash, lastSeq: seq, hashVersion: auditHashVersion}
	m.auditHeadKnown = true
	return ev, nil
}

func (m *Mem) AppendAuditOutbox(_ context.Context, ev AuditEvent) error {
	ev = normalizeAuditEvent(ev)
	detail, err := cloneAuditDetail(ev.Detail)
	if err != nil {
		return err
	}
	ev.Detail = detail
	ev.ChainSeq, ev.HashVersion, ev.PrevHash, ev.Hash = 0, 0, nil, nil

	m.mu.Lock()
	defer m.mu.Unlock()
	m.nextOutbox++
	m.auditOutbox = append(m.auditOutbox, &memAuditOutbox{
		id: m.nextOutbox, payload: ev,
	})
	return nil
}

func (m *Mem) ProcessAuditOutbox(_ context.Context, limit int) (int, error) {
	if limit <= 0 {
		limit = defaultAuditOutboxBatch
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	processed := 0
	attempted := 0
	var firstErr error
	for _, item := range m.auditOutbox {
		if item.processed {
			continue
		}
		// Rows that reached the attempt cap are no longer selected, so they cannot permanently occupy the per-round budget.
		if item.attempts >= auditOutboxMaxAttempts {
			continue
		}
		if attempted >= limit {
			break
		}
		attempted++
		if _, err := m.appendAuditLocked(item.payload); err != nil {
			item.attempts++
			item.lastError = err.Error()
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		item.processed = true
		processed++
	}
	return processed, firstErr
}

// verifyAuditLocked requires the caller to hold a read lock.
func (m *Mem) verifyAuditLocked() []AuditBreak {
	rows := append([]AuditEvent(nil), m.audit...)
	sort.Slice(rows, func(i, j int) bool { return rows[i].ChainSeq < rows[j].ChainSeq })

	v := newAuditVerifier()
	for _, ev := range rows {
		raw, err := auditRowsDetailRaw(ev)
		if err != nil {
			v.addBreak(ev, AuditBreakHash, "canonicalize: "+err.Error())
			continue
		}
		v.add(ev, raw)
	}
	var hp *auditHead
	if m.auditHeadKnown {
		hp = &auditHead{LastHash: m.auditHead.lastHash, LastSeq: m.auditHead.lastSeq, HashVersion: m.auditHead.hashVersion}
	}
	return v.finish(hp)
}

func (m *Mem) VerifyAudit(_ context.Context) ([]AuditBreak, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.verifyAuditLocked(), nil
}

func (m *Mem) VerifyAll(ctx context.Context) ([]AuditBreak, error) {
	return m.VerifyAudit(ctx)
}

// matchAuditRange reports whether the event falls within the export range (from/to/after_id).
func matchAuditRange(ev AuditEvent, f AuditRangeFilter) bool {
	if f.AfterID > 0 && ev.ID <= f.AfterID {
		return false
	}
	if !f.From.IsZero() && ev.At.Before(f.From) {
		return false
	}
	if !f.To.IsZero() && ev.At.After(f.To) {
		return false
	}
	return true
}

func (m *Mem) ListAuditRange(_ context.Context, f AuditRangeFilter) ([]AuditEvent, error) {
	limit := f.Limit
	if limit <= 0 {
		limit = defaultAuditRangeLimit
	}
	if limit > maxAuditRangeLimit {
		limit = maxAuditRangeLimit
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]AuditEvent, 0)
	for _, ev := range m.audit {
		if !matchAuditRange(ev, f) {
			continue
		}
		out = append(out, ev)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (m *Mem) CountAuditRange(_ context.Context, f AuditRangeFilter, limit int) (int, error) {
	if limit <= 0 {
		limit = defaultAuditRangeLimit
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	n := 0
	for _, ev := range m.audit {
		if !matchAuditRange(ev, f) {
			continue
		}
		n++
		if n > limit {
			break
		}
	}
	return n, nil
}

func (m *Mem) ListAudit(_ context.Context, f AuditFilter) ([]AuditEvent, error) {
	limit := clampAuditLimit(f.Limit)
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]AuditEvent, 0)
	for _, ev := range m.audit {
		if f.Actor != "" && ev.Actor != f.Actor {
			continue
		}
		if f.Action != "" && ev.Action != f.Action {
			continue
		}
		if f.BeforeID > 0 && ev.ID >= f.BeforeID {
			continue
		}
		out = append(out, ev)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID > out[j].ID })
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}
