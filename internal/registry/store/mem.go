package store

import (
	"context"
	"sort"
	"sync"
	"time"

	"github.com/njarr/overlink/internal/acl"
)

type Mem struct {
	mu       sync.RWMutex
	networks map[string]Network
	nodes    map[string]Node
	relays   map[string]Relay
	acl      []acl.Rule
	nextACL  uint64
	revision uint64

	tokens   map[string]*memToken // id → token
	tokenIdx map[string]*memToken // string(tokenHash) → token（同一记录指针）
	known    map[string]KnownPeer

	nodeConfigs map[string]memNodeConfig // peerID → 节点覆盖
	relayConfig *RelayConfig             // nil = 系统默认
	adminHash   string                   // 运行时修改的管理员密码 hash
	segments    map[string]VnetSegment   // ownerType/ownerID → 段分配
	nextSegID   uint64
}

type memToken struct {
	tok  Token
	hash string
}

type memNodeConfig struct {
	override NodeConfigOverride
	network  string
	revision uint64
}

func NewMem() *Mem {
	return &Mem{
		networks:    make(map[string]Network),
		nodes:       make(map[string]Node),
		relays:      make(map[string]Relay),
		nextACL:     1,
		tokens:      make(map[string]*memToken),
		tokenIdx:    make(map[string]*memToken),
		known:       make(map[string]KnownPeer),
		nodeConfigs: make(map[string]memNodeConfig),
		segments:    make(map[string]VnetSegment),
	}
}

func segKey(ownerType, ownerID string) string { return ownerType + "/" + ownerID }

func (m *Mem) CreateVnetSegment(_ context.Context, seg VnetSegment) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := segKey(seg.OwnerType, seg.OwnerID)
	if _, ok := m.segments[key]; ok {
		return ErrExists
	}
	m.nextSegID++
	seg.ID = m.nextSegID
	if seg.CreatedAt.IsZero() {
		seg.CreatedAt = time.Now()
	}
	m.segments[key] = seg
	return nil
}

func (m *Mem) GetVnetSegmentByOwner(_ context.Context, ownerType, ownerID string) (VnetSegment, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	seg, ok := m.segments[segKey(ownerType, ownerID)]
	if !ok {
		return VnetSegment{}, ErrNotFound
	}
	return seg, nil
}

func (m *Mem) ListVnetSegments(_ context.Context) ([]VnetSegment, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]VnetSegment, 0, len(m.segments))
	for _, seg := range m.segments {
		out = append(out, seg)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Cidr < out[j].Cidr })
	return out, nil
}

func (m *Mem) UpdateVnetSegment(_ context.Context, ownerType, ownerID, cidr string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := segKey(ownerType, ownerID)
	seg, ok := m.segments[key]
	if !ok {
		return ErrNotFound
	}
	seg.Cidr = cidr
	m.segments[key] = seg
	return nil
}

func (m *Mem) DeleteVnetSegment(_ context.Context, ownerType, ownerID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := segKey(ownerType, ownerID)
	if _, ok := m.segments[key]; !ok {
		return ErrNotFound
	}
	delete(m.segments, key)
	return nil
}

func (m *Mem) CreateNetwork(_ context.Context, n Network) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.networks[n.ID]; ok {
		return ErrExists
	}
	if n.CreatedAt.IsZero() {
		n.CreatedAt = time.Now()
	}
	if n.DefaultConfig.RenewIntervalSec == 0 && n.DefaultConfig.TunMTU == 0 {
		n.DefaultConfig = SystemDefaultConfig()
	}
	m.networks[n.ID] = n
	return nil
}

func (m *Mem) GetNetwork(_ context.Context, id string) (Network, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	n, ok := m.networks[id]
	if !ok {
		return Network{}, ErrNotFound
	}
	return n, nil
}

func (m *Mem) ListNetworks(_ context.Context) ([]Network, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]Network, 0, len(m.networks))
	for _, n := range m.networks {
		out = append(out, n)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (m *Mem) DeleteNetwork(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.networks[id]; !ok {
		return ErrNotFound
	}
	delete(m.networks, id)
	return nil
}

func (m *Mem) PutNode(_ context.Context, n Node) (uint64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.nodes[n.PeerID] = n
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

func (m *Mem) Routes(_ context.Context) ([]Route, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []Route
	for id, n := range m.nodes {
		for _, v := range n.Vnets {
			out = append(out, Route{VnetCIDR: v.Cidr, Subnet: v.RealSubnet, PeerID: id, Network: n.Network})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].VnetCIDR < out[j].VnetCIDR })
	return out, nil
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

func (m *Mem) PutACL(_ context.Context, rule acl.Rule) (acl.Rule, uint64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if rule.ID == 0 {
		rule.ID = m.nextACL
		m.nextACL++
		m.acl = append(m.acl, rule)
	} else {
		found := false
		for i := range m.acl {
			if m.acl[i].ID == rule.ID {
				m.acl[i] = rule
				found = true
				break
			}
		}
		if !found {
			return acl.Rule{}, 0, ErrNotFound
		}
	}
	m.revision++
	return rule, m.revision, nil
}

func (m *Mem) DeleteACL(_ context.Context, id uint64) (uint64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.acl {
		if m.acl[i].ID == id {
			m.acl = append(m.acl[:i], m.acl[i+1:]...)
			m.revision++
			return m.revision, nil
		}
	}
	return 0, ErrNotFound
}

func (m *Mem) ListACL(_ context.Context) ([]acl.Rule, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := append([]acl.Rule(nil), m.acl...)
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func cloneNode(n Node) Node {
	n.Addrs = append([]string(nil), n.Addrs...)
	n.RelayAddrs = append([]string(nil), n.RelayAddrs...)
	n.ReachableSubnets = append([]string(nil), n.ReachableSubnets...)
	n.Vnets = append([]Vnet(nil), n.Vnets...)
	return n
}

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

func (m *Mem) UpdateNetworkConfig(_ context.Context, network string, cfg NodeConfig) (uint64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n, ok := m.networks[network]
	if !ok {
		return 0, ErrNotFound
	}
	cfg.ReachableSubnets = append([]string(nil), cfg.ReachableSubnets...)
	n.DefaultConfig = cfg
	n.ConfigRevision++
	m.networks[network] = n
	m.revision++ // 配置变更走既有 revision 同步通道
	return n.ConfigRevision, nil
}

func (m *Mem) GetNodeConfig(_ context.Context, peerID string) (NodeConfigOverride, uint64, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	c, ok := m.nodeConfigs[peerID]
	if !ok {
		return NodeConfigOverride{}, 0, ErrNotFound
	}
	return cloneOverride(c.override), c.revision, nil
}

func (m *Mem) PutNodeConfig(_ context.Context, peerID, network string, override NodeConfigOverride) (uint64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rev := m.nodeConfigs[peerID].revision + 1
	m.nodeConfigs[peerID] = memNodeConfig{override: cloneOverride(override), network: network, revision: rev}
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

func (m *Mem) GetAdminPasswordHash(_ context.Context) (string, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.adminHash, nil
}

func (m *Mem) SetAdminPasswordHash(_ context.Context, hash string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.adminHash = hash
	return nil
}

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
	out.ReachableSubnets = append([]string(nil), o.ReachableSubnets...)
	if o.Region != nil {
		r := *o.Region
		out.Region = &r
	}
	return out
}
