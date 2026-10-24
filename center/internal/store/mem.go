package store

import (
	"context"
	"sort"
	"sync"
	"time"

	"github.com/lanmusec/teleporter/shared/proxyacl"
)

// Mem 是内存实现。它保证与 Postgres 相同的业务不变量（唯一性、owner 存在性、
// 网络全局 slug、last-admin、令牌原子扣减等）；Postgres 通过外键提供的引用
// 完整性在 Mem 中做显式校验。
type Mem struct {
	mu             sync.RWMutex
	networks       map[uint64]Network // uid → network
	nextNetworkUID uint64
	nodes          map[string]Node
	relays         map[string]Relay
	proxyACL       []proxyacl.Rule
	nextACL        uint64
	devices        map[uint64]ClientDevice
	nextDevice     uint64
	deviceEpoch    uint64
	revision       uint64

	overlayState    []byte
	overlayRevision uint64

	tokens   map[string]*memToken // id → token
	tokenIdx map[string]*memToken // string(tokenHash) → token（同一记录指针）
	known    map[string]KnownPeer

	nodeConfigs map[string]memNodeConfig // peerID → 节点覆盖
	relayConfig *RelayConfig             // nil = 无行/系统默认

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

// memAuditHead 是内存链头。
type memAuditHead struct {
	lastHash    []byte
	lastSeq     int64
	hashVersion int
}

// memAuditOutbox 是待追链事件（payload 为 AppendAuditOutbox 时的归一化副本）。
type memAuditOutbox struct {
	id        uint64
	payload   AuditEvent
	processed bool
	attempts  int
	lastError string
}

type memToken struct {
	tok  Token
	hash string
}

type memNodeConfig struct {
	override   NodeConfigOverride
	networkUID uint64
	revision   uint64
}

func NewMem() *Mem {
	return &Mem{
		networks:       make(map[uint64]Network),
		nodes:          make(map[string]Node),
		relays:         make(map[string]Relay),
		nextACL:        1,
		devices:        make(map[uint64]ClientDevice),
		nextDevice:     1,
		tokens:         make(map[string]*memToken),
		tokenIdx:       make(map[string]*memToken),
		known:          make(map[string]KnownPeer),
		nodeConfigs:    make(map[string]memNodeConfig),
		users:          make(map[uint64]User),
		networkMembers: make(map[uint64]map[uint64]NetworkMember),
	}
}

// —— 网络 ——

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
	if n.DefaultConfig.RenewIntervalSec == 0 {
		n.DefaultConfig = SystemDefaultConfig()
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

// deleteNetworkLocked 删除网络及其节点/令牌/known_peers/节点配置/ACL/成员
// （调用方持写锁）。
func (m *Mem) deleteNetworkLocked(uid uint64) {
	delete(m.networks, uid)
	for id, n := range m.nodes {
		if n.NetworkUID == uid {
			delete(m.nodes, id)
		}
	}
	for id, mt := range m.tokens {
		if mt.tok.NetworkUID == uid {
			delete(m.tokens, id)
			delete(m.tokenIdx, mt.hash)
		}
	}
	for id, k := range m.known {
		if k.NetworkUID == uid {
			delete(m.known, id)
		}
	}
	for id, c := range m.nodeConfigs {
		if c.networkUID == uid {
			delete(m.nodeConfigs, id)
		}
	}
	kept := m.proxyACL[:0]
	for _, r := range m.proxyACL {
		if r.NetworkUID != uid {
			kept = append(kept, r)
		}
	}
	m.proxyACL = kept
	delete(m.networkMembers, uid)
	m.revision++
}

func (m *Mem) UpdateNetworkConfig(_ context.Context, networkUID uint64, cfg NodeConfig) (uint64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n, ok := m.networks[networkUID]
	if !ok {
		return 0, ErrNotFound
	}
	cfg.EgressCIDRs = append([]string(nil), cfg.EgressCIDRs...)
	n.DefaultConfig = cfg
	n.ConfigRevision++
	m.networks[networkUID] = n
	m.revision++ // 配置变更走既有 revision 同步通道
	return n.ConfigRevision, nil
}

// —— 网络只读成员 ——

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

// —— 节点 / 路由 ——

func (m *Mem) PutNode(_ context.Context, n Node) (uint64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.nodes[n.PeerID] = cloneNode(n)
	m.revision++
	return m.revision, nil
}

func (m *Mem) TouchNode(_ context.Context, peerID string, lastSeen time.Time, appliedConfigRev uint64, restartPending bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	n, ok := m.nodes[peerID]
	if !ok {
		return ErrNotFound
	}
	n.LastSeen = lastSeen
	n.AppliedConfigRevision = appliedConfigRev
	n.RestartPending = restartPending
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
	m.relays[r.PeerID] = r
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

func (m *Mem) PutProxyACL(_ context.Context, rule proxyacl.Rule) (proxyacl.Rule, uint64, error) {
	rule.Normalize()
	m.mu.Lock()
	defer m.mu.Unlock()
	if rule.ID == 0 {
		rule.ID = m.nextACL
		m.nextACL++
		m.proxyACL = append(m.proxyACL, rule)
	} else {
		found := false
		for i := range m.proxyACL {
			if m.proxyACL[i].ID == rule.ID {
				m.proxyACL[i] = rule
				found = true
				break
			}
		}
		if !found {
			return proxyacl.Rule{}, 0, ErrNotFound
		}
	}
	m.revision++
	return rule, m.revision, nil
}

func (m *Mem) DeleteProxyACL(_ context.Context, id uint64) (uint64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.proxyACL {
		if m.proxyACL[i].ID == id {
			m.proxyACL = append(m.proxyACL[:i], m.proxyACL[i+1:]...)
			m.revision++
			return m.revision, nil
		}
	}
	return 0, ErrNotFound
}

func (m *Mem) ListProxyACL(_ context.Context) ([]proxyacl.Rule, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := append([]proxyacl.Rule(nil), m.proxyACL...)
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// —— PC 客户端设备 ——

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
		if existing.PeerID != d.PeerID {
			continue
		}
		if existing.UserID != d.UserID {
			return ClientDevice{}, ErrExists
		}
		if existing.Status == ClientDeviceRevoked {
			return ClientDevice{}, ErrDeviceRevoked
		}
		existing.Name = d.Name
		existing.Platform = d.Platform
		existing.LastSeenAt = time.Now()
		m.devices[id] = existing
		return existing, nil
	}
	now := time.Now()
	d.ID = m.nextDevice
	m.nextDevice++
	d.Status = ClientDeviceActive
	d.CreatedAt = now
	d.LastSeenAt = now
	d.RevokedAt = nil
	m.devices[d.ID] = d
	return d, nil
}

func (m *Mem) GetClientDeviceByPeer(_ context.Context, peerID string) (ClientDevice, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, d := range m.devices {
		if d.PeerID == peerID {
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
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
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
	n.EgressCIDRs = append([]string(nil), n.EgressCIDRs...)
	return n
}

// —— 准入：enroll token 与 known_peers ——

func (m *Mem) CreateToken(_ context.Context, t Token, tokenHash []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.tokens[t.ID]; ok {
		return ErrExists
	}
	key := string(tokenHash)
	if _, ok := m.tokenIdx[key]; ok {
		return ErrExists
	}
	t.UsedBy = append([]string(nil), t.UsedBy...)
	if t.UsedBy == nil {
		t.UsedBy = []string{}
	}
	mt := &memToken{tok: t, hash: key}
	m.tokens[t.ID] = mt
	m.tokenIdx[key] = mt
	return nil
}

func (m *Mem) ListTokens(_ context.Context) ([]Token, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]Token, 0, len(m.tokens))
	for _, mt := range m.tokens {
		t := mt.tok
		t.UsedBy = append([]string{}, t.UsedBy...)
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out, nil
}

func (m *Mem) GetTokenByHash(_ context.Context, tokenHash []byte) (Token, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	mt, ok := m.tokenIdx[string(tokenHash)]
	if !ok {
		return Token{}, ErrNotFound
	}
	t := mt.tok
	t.UsedBy = append([]string{}, t.UsedBy...)
	return t, nil
}

func (m *Mem) ConsumeToken(_ context.Context, tokenHash []byte, peerID string, now time.Time) (Token, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	mt, ok := m.tokenIdx[string(tokenHash)]
	if !ok {
		return Token{}, ErrNotFound
	}
	if now.After(mt.tok.ExpiresAt) {
		return Token{}, ErrTokenExpired
	}
	if mt.tok.UsesLeft <= 0 {
		return Token{}, ErrTokenExhausted
	}
	mt.tok.UsesLeft--
	mt.tok.UsedBy = append(mt.tok.UsedBy, peerID)
	out := mt.tok
	out.UsedBy = append([]string{}, mt.tok.UsedBy...)
	return out, nil
}

func (m *Mem) DeleteToken(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	mt, ok := m.tokens[id]
	if !ok {
		return ErrNotFound
	}
	delete(m.tokens, id)
	delete(m.tokenIdx, mt.hash)
	return nil
}

func (m *Mem) PutKnownPeer(_ context.Context, k KnownPeer) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if k.FirstEnrolledAt.IsZero() {
		k.FirstEnrolledAt = time.Now()
	}
	if old, ok := m.known[k.PeerID]; ok && !old.FirstEnrolledAt.IsZero() {
		k.FirstEnrolledAt = old.FirstEnrolledAt
	}
	m.known[k.PeerID] = k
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

// —— 节点配置 ——

func (m *Mem) GetNodeConfig(_ context.Context, peerID string) (NodeConfigOverride, uint64, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	c, ok := m.nodeConfigs[peerID]
	if !ok {
		return NodeConfigOverride{}, 0, ErrNotFound
	}
	return cloneOverride(c.override), c.revision, nil
}

func (m *Mem) PutNodeConfig(_ context.Context, peerID string, networkUID uint64, override NodeConfigOverride) (uint64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rev := m.nodeConfigs[peerID].revision + 1
	m.nodeConfigs[peerID] = memNodeConfig{override: cloneOverride(override), networkUID: networkUID, revision: rev}
	m.revision++ // 配置变更走既有 revision 同步通道
	return rev, nil
}

func (m *Mem) DeleteNodeConfig(_ context.Context, peerID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.nodeConfigs[peerID]; !ok {
		return ErrNotFound
	}
	delete(m.nodeConfigs, peerID)
	return nil
}

// —— 中继配置 ——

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

// cloneOverride 复制覆盖结构（切片与字符串指针深拷贝；数值指针不可变共享）。
func cloneOverride(o NodeConfigOverride) NodeConfigOverride {
	out := o
	out.EgressCIDRs = append([]string(nil), o.EgressCIDRs...)
	if o.Region != nil {
		r := *o.Region
		out.Region = &r
	}
	return out
}

// —— 用户 ——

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

// countEnabledAdminsLocked 统计启用的 admin（调用方须持锁）。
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

// —— 审计（单一全局链）——

func (m *Mem) AppendAudit(_ context.Context, ev AuditEvent) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, err := m.appendAuditLocked(ev)
	return err
}

// appendAuditLocked 在写锁内串行链化：seq+1、prev=链头、hash=sha256(prev||canonical)。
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
		// 达到尝试上限的毒行不再选中，避免永久占据每轮分发额度。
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

// verifyAuditLocked 要求调用方持有读锁。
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

// matchAuditRange 判断事件是否落在导出范围内（from/to/after_id）。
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
