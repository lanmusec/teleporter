package store

import (
	"context"
	"sort"
	"sync"
	"time"

	"github.com/lanmusec/teleporter/internal/acl"
)

// Mem 是内存实现。它保证与 Postgres 相同的业务不变量（唯一性、owner 唯一性、
// 令牌原子扣减等）；Postgres 通过外键提供的引用完整性（网络/团队/用户存在性）
// 在 Mem 中仅对团队 owner 创建/移交做显式校验，其余依赖调用方传入有效引用。
type Mem struct {
	mu             sync.RWMutex
	networks       map[uint64]Network // uid → network
	nextNetworkUID uint64
	nodes          map[string]Node
	relays         map[string]Relay
	acl            []acl.Rule
	nextACL        uint64
	revision       uint64

	tokens   map[string]*memToken // id → token
	tokenIdx map[string]*memToken // string(tokenHash) → token（同一记录指针）
	known    map[string]KnownPeer

	nodeConfigs       map[string]memNodeConfig // peerID → 节点覆盖
	relayConfig       *RelayConfig             // nil = 无行/系统默认
	relayConfigSource string                   // default|deployment|platform
	adminHash         string                   // 运行时修改的管理员密码 hash

	users     map[uint64]User
	nextUser  uint64
	userToken map[uint64]*memUserToken
	nextUT    uint64

	teams    map[uint64]Team
	nextTeam uint64
	members  map[uint64]map[uint64]TeamMember // teamID → userID → member
	invites  map[uint64]*memInvite            // invite id → invite
	inviteID map[string]*memInvite            // string(tokenHash) → invite
	nextInv  uint64

	apiTokens   map[uint64]*memAPIToken // id → token
	apiTokenIdx map[string]*memAPIToken // string(tokenHash) → token
	nextAPITok  uint64

	recovery map[uint64]map[string]*time.Time // userID → string(codeHash) → used_at (nil=unused)

	identities map[string]UserIdentity // issuer+"\x00"+subject → identity

	platformAdmins map[uint64]PlatformAdmin // userID → grant

	peerings    map[uint64]Peering // id → peering
	nextPeering uint64

	audit       []AuditEvent
	nextAudit   uint64
	auditHeads  map[string]memAuditHead
	auditOutbox []*memAuditOutbox
	nextOutbox  uint64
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
	scopeID   uint64
	payload   AuditEvent
	processed bool
	attempts  int
	lastError string
}

type memAPIToken struct {
	tok  APIToken
	hash string
}

type memToken struct {
	tok  Token
	hash string
}

type memInvite struct {
	inv  TeamInvite
	hash string
}

type memNodeConfig struct {
	override   NodeConfigOverride
	networkUID uint64
	revision   uint64
}

type memUserToken struct {
	tok  UserToken
	hash string
}

func NewMem() *Mem {
	return &Mem{
		networks:    make(map[uint64]Network),
		nodes:       make(map[string]Node),
		relays:      make(map[string]Relay),
		nextACL:     1,
		tokens:      make(map[string]*memToken),
		tokenIdx:    make(map[string]*memToken),
		known:       make(map[string]KnownPeer),
		nodeConfigs: make(map[string]memNodeConfig),
		users:       make(map[uint64]User),
		userToken:   make(map[uint64]*memUserToken),
		teams:       make(map[uint64]Team),
		members:     make(map[uint64]map[uint64]TeamMember),
		invites:     make(map[uint64]*memInvite),
		inviteID:    make(map[string]*memInvite),
		apiTokens:   make(map[uint64]*memAPIToken),
		apiTokenIdx: make(map[string]*memAPIToken),
		recovery:    make(map[uint64]map[string]*time.Time),
		identities:  make(map[string]UserIdentity),

		platformAdmins: make(map[uint64]PlatformAdmin),

		peerings: make(map[uint64]Peering),

		auditHeads: make(map[string]memAuditHead),
	}
}

func (m *Mem) CreateNetwork(_ context.Context, n Network) error {
	if n.TeamID == 0 || n.ID == "" {
		return ErrInvalidArgument
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, e := range m.networks {
		if e.TeamID == n.TeamID && e.ID == n.ID {
			return ErrExists
		}
	}
	return m.insertNetworkLocked(n)
}

func (m *Mem) CreateNetworkCapped(_ context.Context, n Network, max int) error {
	if n.TeamID == 0 || n.ID == "" {
		return ErrInvalidArgument
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.teams[n.TeamID]; !ok {
		return ErrNotFound
	}
	count := 0
	for _, e := range m.networks {
		if e.TeamID == n.TeamID {
			count++
			if e.ID == n.ID {
				return ErrExists
			}
		}
	}
	if max > 0 && count >= max {
		return ErrLimit
	}
	return m.insertNetworkLocked(n)
}

func (m *Mem) insertNetworkLocked(n Network) error {
	if n.VnetPlacement != "" {
		c, err := canonicalCIDR(n.VnetPlacement)
		if err != nil {
			return err
		}
		for _, e := range m.networks {
			if e.VnetPlacement != "" && cidrsOverlap(c, e.VnetPlacement) {
				return ErrExists
			}
		}
		n.VnetPlacement = c
	}
	m.nextNetworkUID++
	n.UID = m.nextNetworkUID
	if n.CreatedAt.IsZero() {
		n.CreatedAt = time.Now()
	}
	if n.DefaultConfig.RenewIntervalSec == 0 && n.DefaultConfig.TunMTU == 0 {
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

func (m *Mem) GetNetworkByTeamAndID(_ context.Context, teamID uint64, id string) (Network, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, n := range m.networks {
		if n.TeamID == teamID && n.ID == id {
			return n, nil
		}
	}
	return Network{}, ErrNotFound
}

func (m *Mem) ListNetworksByTeam(_ context.Context, teamID uint64) ([]Network, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]Network, 0)
	for _, n := range m.networks {
		if n.TeamID == teamID {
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

// deleteNetworkLocked 删除网络及其节点/令牌/known_peers/节点配置/ACL（调用方持写锁）。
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
	kept := m.acl[:0]
	for _, r := range m.acl {
		if r.NetworkUID != uid {
			kept = append(kept, r)
		}
	}
	m.acl = kept
	for id, p := range m.peerings {
		if p.NetworkAUID == uid || p.NetworkBUID == uid {
			delete(m.peerings, id)
		}
	}
	m.revision++
}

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

func (m *Mem) Routes(_ context.Context) ([]Route, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []Route
	for id, n := range m.nodes {
		for _, v := range n.Vnets {
			out = append(out, Route{VnetCIDR: v.Cidr, Subnet: v.RealSubnet, PeerID: id, NetworkUID: n.NetworkUID})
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

func (m *Mem) CreateTokenCapped(_ context.Context, teamID uint64, t Token, tokenHash []byte, max int) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	net, ok := m.networks[t.NetworkUID]
	if !ok || net.TeamID != teamID {
		return ErrNotFound
	}
	count := 0
	for _, mt := range m.tokens {
		if n, ok := m.networks[mt.tok.NetworkUID]; ok && n.TeamID == teamID {
			count++
		}
	}
	if max > 0 && count >= max {
		return ErrLimit
	}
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

func (m *Mem) UpdateNetworkConfig(_ context.Context, networkUID uint64, cfg NodeConfig) (uint64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n, ok := m.networks[networkUID]
	if !ok {
		return 0, ErrNotFound
	}
	cfg.ReachableSubnets = append([]string(nil), cfg.ReachableSubnets...)
	n.DefaultConfig = cfg
	n.ConfigRevision++
	m.networks[networkUID] = n
	m.revision++ // 配置变更走既有 revision 同步通道
	return n.ConfigRevision, nil
}

// —— vnet placement / peering ——

func (m *Mem) ListVnetPlacements(_ context.Context) ([]VnetPlacement, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]VnetPlacement, 0)
	for _, n := range m.networks {
		if n.VnetPlacement == "" {
			continue
		}
		out = append(out, VnetPlacement{
			NetworkUID: n.UID, NetworkID: n.ID, NetworkName: n.Name,
			TeamID: n.TeamID, CIDR: n.VnetPlacement,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].NetworkUID < out[j].NetworkUID })
	return out, nil
}

func (m *Mem) BeginNetworkRegistration(_ context.Context, networkUID uint64) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n, ok := m.networks[networkUID]
	if !ok {
		return "", ErrNotFound
	}
	n.PlacementLocked = true
	m.networks[networkUID] = n
	return n.VnetPlacement, nil
}

func (m *Mem) UpdateNetworkPlacement(_ context.Context, networkUID uint64, cidr string) error {
	c, err := canonicalCIDR(cidr)
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	n, ok := m.networks[networkUID]
	if !ok {
		return ErrNotFound
	}
	if n.PlacementLocked {
		return ErrLocked
	}
	for _, node := range m.nodes {
		if node.NetworkUID == networkUID {
			return ErrNotEmpty
		}
	}
	for _, mt := range m.tokens {
		if mt.tok.NetworkUID == networkUID {
			return ErrNotEmpty
		}
	}
	// routes 在 Mem 中由节点派生，节点检查已覆盖。
	for uid, other := range m.networks {
		if uid == networkUID || other.VnetPlacement == "" {
			continue
		}
		if cidrsOverlap(c, other.VnetPlacement) {
			return ErrExists
		}
	}
	n.VnetPlacement = c
	m.networks[networkUID] = n
	return nil
}

func (m *Mem) CreatePeering(_ context.Context, networkUID, targetNetworkUID, requestedBy uint64) (Peering, error) {
	if networkUID == 0 || targetNetworkUID == 0 || networkUID == targetNetworkUID {
		return Peering{}, ErrInvalidArgument
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok := m.networks[networkUID]
	if !ok {
		return Peering{}, ErrNotFound
	}
	b, ok := m.networks[targetNetworkUID]
	if !ok {
		return Peering{}, ErrNotFound
	}
	if a.VnetPlacement == "" || b.VnetPlacement == "" {
		return Peering{}, ErrPlacementRequired
	}
	if cidrsOverlap(a.VnetPlacement, b.VnetPlacement) {
		return Peering{}, ErrVnetConflict
	}
	auid, buid := networkUID, targetNetworkUID
	if auid > buid {
		auid, buid = buid, auid
	}
	now := time.Now().UTC()
	for id, p := range m.peerings {
		if p.NetworkAUID != auid || p.NetworkBUID != buid {
			continue
		}
		if p.Status == PeeringPending || p.Status == PeeringActive {
			return Peering{}, ErrExists
		}
		p.Status = PeeringPending
		p.RequestedNetworkUID = networkUID
		p.RequestedBy = requestedBy
		p.ApprovedBy = 0
		p.UpdatedAt = now
		m.peerings[id] = p
		m.revision++
		return p, nil
	}
	m.nextPeering++
	p := Peering{
		ID: m.nextPeering, NetworkAUID: auid, NetworkBUID: buid,
		RequestedNetworkUID: networkUID,
		Status:              PeeringPending, RequestedBy: requestedBy, CreatedAt: now, UpdatedAt: now,
	}
	m.peerings[p.ID] = p
	m.revision++
	return p, nil
}

func (m *Mem) GetPeering(_ context.Context, id uint64) (Peering, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	p, ok := m.peerings[id]
	if !ok {
		return Peering{}, ErrNotFound
	}
	return p, nil
}

func (m *Mem) ListPeeringsForNetwork(_ context.Context, networkUID uint64) ([]Peering, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if _, ok := m.networks[networkUID]; !ok {
		return nil, ErrNotFound
	}
	var out []Peering
	for _, p := range m.peerings {
		if p.NetworkAUID == networkUID || p.NetworkBUID == networkUID {
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (m *Mem) ListPeeringsForTeam(_ context.Context, teamID uint64, status PeeringStatus) ([]Peering, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if _, ok := m.teams[teamID]; !ok {
		return nil, ErrNotFound
	}
	var out []Peering
	for _, p := range m.peerings {
		if status != "" && p.Status != status {
			continue
		}
		inTeam := false
		if n, ok := m.networks[p.NetworkAUID]; ok && n.TeamID == teamID {
			inTeam = true
		}
		if n, ok := m.networks[p.NetworkBUID]; ok && n.TeamID == teamID {
			inTeam = true
		}
		if inTeam {
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// peeringInTeamLocked 校验 peering 的任一侧属于团队（否则 ErrNotFound，避免跨团队探测）。
func (m *Mem) peeringInTeamLocked(teamID uint64, p Peering) bool {
	if n, ok := m.networks[p.NetworkAUID]; ok && n.TeamID == teamID {
		return true
	}
	if n, ok := m.networks[p.NetworkBUID]; ok && n.TeamID == teamID {
		return true
	}
	return false
}

// peeringDecisionAllowedLocked 校验团队能否接受/拒绝 peering（HTTP 层再限定
// owner）：同团队允许；跨团队只允许目标（非发起方）网络所属团队；发起方/
// 无关团队一律 false（对外 ErrNotFound）。RequestedNetworkUID=0 仅回退同团队。
func (m *Mem) peeringDecisionAllowedLocked(teamID uint64, p Peering) bool {
	a, okA := m.networks[p.NetworkAUID]
	b, okB := m.networks[p.NetworkBUID]
	if !okA || !okB {
		return false
	}
	if a.TeamID == b.TeamID {
		return a.TeamID == teamID
	}
	if p.RequestedNetworkUID == 0 {
		return false // 迁移前跨团队行不存在；无法判定目标，按不可审批处理
	}
	targetUID := p.TargetNetworkUID()
	switch targetUID {
	case p.NetworkAUID:
		return a.TeamID == teamID
	case p.NetworkBUID:
		return b.TeamID == teamID
	default:
		return false
	}
}

func (m *Mem) AcceptPeering(_ context.Context, teamID, peeringID, approvedBy uint64) (Peering, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.peerings[peeringID]
	if !ok || !m.peeringDecisionAllowedLocked(teamID, p) {
		return Peering{}, ErrNotFound
	}
	if p.Status != PeeringPending {
		return Peering{}, ErrPeeringNotPending
	}
	a, okA := m.networks[p.NetworkAUID]
	b, okB := m.networks[p.NetworkBUID]
	if !okA || !okB {
		return Peering{}, ErrNotFound
	}
	if a.VnetPlacement == "" || b.VnetPlacement == "" {
		return Peering{}, ErrPlacementRequired
	}
	if cidrsOverlap(a.VnetPlacement, b.VnetPlacement) {
		return Peering{}, ErrVnetConflict
	}
	p.Status = PeeringActive
	p.ApprovedBy = approvedBy
	p.UpdatedAt = time.Now().UTC()
	m.peerings[peeringID] = p
	m.revision++ // 路由/ACL 视图变化，触发网关 Sync
	return p, nil
}

func (m *Mem) RejectPeering(_ context.Context, teamID, peeringID uint64) (Peering, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.peerings[peeringID]
	if !ok || !m.peeringDecisionAllowedLocked(teamID, p) {
		return Peering{}, ErrNotFound
	}
	if p.Status != PeeringPending {
		return Peering{}, ErrPeeringNotPending
	}
	p.Status = PeeringRejected
	p.UpdatedAt = time.Now().UTC()
	m.peerings[peeringID] = p
	m.revision++
	return p, nil
}

func (m *Mem) RevokePeering(_ context.Context, teamID, peeringID uint64) (Peering, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.peerings[peeringID]
	if !ok || !m.peeringInTeamLocked(teamID, p) {
		return Peering{}, ErrNotFound
	}
	if p.Status == PeeringRevoked {
		return p, nil // 幂等
	}
	p.Status = PeeringRevoked
	p.UpdatedAt = time.Now().UTC()
	m.peerings[peeringID] = p
	m.revision++
	return p, nil
}

func (m *Mem) ActivePeerNetworkUIDs(_ context.Context, networkUID uint64) ([]uint64, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if _, ok := m.networks[networkUID]; !ok {
		return nil, ErrNotFound
	}
	var out []uint64
	for _, p := range m.peerings {
		if p.Status != PeeringActive {
			continue
		}
		switch networkUID {
		case p.NetworkAUID:
			out = append(out, p.NetworkBUID)
		case p.NetworkBUID:
			out = append(out, p.NetworkAUID)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out, nil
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
	m.relayConfigSource = "platform"
	return nil
}

func (m *Mem) EnsureRelayConfig(_ context.Context, cfg RelayConfig) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	// 仅无行（Mem 无迁移预置行）或迁移预置的默认行可被部署种子覆盖。
	if m.relayConfig != nil && m.relayConfigSource != "default" {
		return false, nil
	}
	c := cfg
	m.relayConfig = &c
	m.relayConfigSource = "deployment"
	return true, nil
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
	u.Email = normalizeEmail(u.Email)
	for _, e := range m.users {
		if e.Username == u.Username {
			return 0, ErrExists
		}
		if u.Email != "" && normalizeEmail(e.Email) == u.Email {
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

func (m *Mem) CreateUserWithTeamOwner(_ context.Context, u User, team Team) (uint64, uint64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	userID, err := m.createUserLocked(u)
	if err != nil {
		return 0, 0, err
	}
	teamID, err := m.createTeamWithOwnerLocked(team, userID)
	if err != nil {
		delete(m.users, userID)
		return 0, 0, err
	}
	return userID, teamID, nil
}

func (m *Mem) CreateUserAsTeamOwner(_ context.Context, u User, teamID uint64) (uint64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.teams[teamID]; !ok {
		return 0, ErrNotFound
	}
	for _, mem := range m.members[teamID] {
		if mem.Role == RoleOwner {
			return 0, ErrOwnerImmutable
		}
	}
	userID, err := m.createUserLocked(u)
	if err != nil {
		return 0, err
	}
	m.members[teamID][userID] = TeamMember{TeamID: teamID, UserID: userID, Role: RoleOwner, JoinedAt: time.Now()}
	return userID, nil
}

func (m *Mem) CreateUserWithTeamMember(_ context.Context, u User, teamID uint64, role TeamRole) (uint64, error) {
	if !memberRoleValid(role) {
		if role == RoleOwner {
			return 0, ErrOwnerImmutable
		}
		return 0, ErrInvalidArgument
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.teams[teamID]; !ok {
		return 0, ErrNotFound
	}
	userID, err := m.createUserLocked(u)
	if err != nil {
		return 0, err
	}
	m.members[teamID][userID] = TeamMember{TeamID: teamID, UserID: userID, Role: role, JoinedAt: time.Now()}
	return userID, nil
}

// —— OIDC 身份绑定 ——

func identityKey(issuer, subject string) string { return issuer + "\x00" + subject }

func validIdentityIdent(issuer, subject string) bool {
	return issuer != "" && subject != ""
}

// insertIdentityLocked 校验唯一性后写入 (issuer, subject) 绑定。
func (m *Mem) insertIdentityLocked(ident UserIdentity) error {
	if !validIdentityIdent(ident.Issuer, ident.Subject) || ident.UserID == 0 {
		return ErrInvalidArgument
	}
	if _, ok := m.users[ident.UserID]; !ok {
		return ErrNotFound
	}
	if _, ok := m.identities[identityKey(ident.Issuer, ident.Subject)]; ok {
		return ErrExists
	}
	for _, other := range m.identities {
		if other.UserID == ident.UserID && other.Issuer == ident.Issuer {
			return ErrExists
		}
	}
	ident.Email = normalizeEmail(ident.Email)
	if ident.CreatedAt.IsZero() {
		ident.CreatedAt = time.Now()
	}
	m.identities[identityKey(ident.Issuer, ident.Subject)] = ident
	return nil
}

func (m *Mem) GetUserIdentity(_ context.Context, issuer, subject string) (UserIdentity, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	ident, ok := m.identities[identityKey(issuer, subject)]
	if !ok {
		return UserIdentity{}, ErrNotFound
	}
	return ident, nil
}

func (m *Mem) GetUserIdentityByUser(_ context.Context, userID uint64, issuer string) (UserIdentity, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, ident := range m.identities {
		if ident.UserID == userID && ident.Issuer == issuer {
			return ident, nil
		}
	}
	return UserIdentity{}, ErrNotFound
}

func (m *Mem) CreateUserIdentity(_ context.Context, ident UserIdentity) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.insertIdentityLocked(ident)
}

func (m *Mem) DeleteUserIdentity(_ context.Context, issuer, subject string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := identityKey(issuer, subject)
	if _, ok := m.identities[key]; !ok {
		return ErrNotFound
	}
	delete(m.identities, key)
	return nil
}

// CreateOIDCUserWithTeamOwner 原子创建用户 + 个人团队 + owner 关系 + 身份绑定。
// 失败时回滚已写入的行，避免留下孤儿用户/团队。
func (m *Mem) CreateOIDCUserWithTeamOwner(_ context.Context, u User, team Team, ident UserIdentity) (uint64, uint64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !validIdentityIdent(ident.Issuer, ident.Subject) {
		return 0, 0, ErrInvalidArgument
	}
	if _, ok := m.identities[identityKey(ident.Issuer, ident.Subject)]; ok {
		return 0, 0, ErrExists
	}
	userID, err := m.createUserLocked(u)
	if err != nil {
		return 0, 0, err
	}
	teamID, err := m.createTeamWithOwnerLocked(team, userID)
	if err != nil {
		delete(m.users, userID)
		return 0, 0, err
	}
	ident.UserID = userID
	if err := m.insertIdentityLocked(ident); err != nil {
		delete(m.users, userID)
		delete(m.teams, teamID)
		delete(m.members, teamID)
		return 0, 0, err
	}
	return userID, teamID, nil
}

// CreateOIDCUserWithTeamMember 原子创建用户 + 加入既有团队 + 身份绑定。
func (m *Mem) CreateOIDCUserWithTeamMember(_ context.Context, u User, teamID uint64, role TeamRole, ident UserIdentity) (uint64, error) {
	if !memberRoleValid(role) {
		if role == RoleOwner {
			return 0, ErrOwnerImmutable
		}
		return 0, ErrInvalidArgument
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if !validIdentityIdent(ident.Issuer, ident.Subject) {
		return 0, ErrInvalidArgument
	}
	if _, ok := m.teams[teamID]; !ok {
		return 0, ErrNotFound
	}
	if _, ok := m.identities[identityKey(ident.Issuer, ident.Subject)]; ok {
		return 0, ErrExists
	}
	userID, err := m.createUserLocked(u)
	if err != nil {
		return 0, err
	}
	if m.members[teamID] == nil {
		m.members[teamID] = make(map[uint64]TeamMember)
	}
	m.members[teamID][userID] = TeamMember{TeamID: teamID, UserID: userID, Role: role, JoinedAt: time.Now()}
	ident.UserID = userID
	if err := m.insertIdentityLocked(ident); err != nil {
		delete(m.users, userID)
		delete(m.members[teamID], userID)
		return 0, err
	}
	return userID, nil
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

func (m *Mem) GetUserByUsernameOrEmail(_ context.Context, login string) (User, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	email := normalizeEmail(login)
	for _, u := range m.users {
		if u.Username == login {
			return u, nil
		}
	}
	if email != "" {
		for _, u := range m.users {
			if u.Email != "" && normalizeEmail(u.Email) == email {
				return u, nil
			}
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

func (m *Mem) SetUserEmailVerified(_ context.Context, id uint64, verified bool) error {
	return m.updateUser(id, func(u *User) { u.EmailVerified = verified })
}

func (m *Mem) SetUserDisabled(_ context.Context, id uint64, disabled bool) error {
	return m.updateUser(id, func(u *User) { u.Disabled = disabled })
}

// DisableUserIfNotOwner 在写锁内同时校验 owner membership 并置 disabled，
// 与 TransferTeamOwner 互斥（Mem 全局锁即事务边界）。
func (m *Mem) DisableUserIfNotOwner(_ context.Context, id uint64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[id]
	if !ok {
		return ErrNotFound
	}
	for _, members := range m.members {
		if mem, ok := members[id]; ok && mem.Role == RoleOwner {
			return ErrOwnerImmutable
		}
	}
	u.Disabled = true
	u.UpdatedAt = time.Now()
	m.users[id] = u
	return nil
}

func (m *Mem) SetUserMustChangePassword(_ context.Context, id uint64, must bool) error {
	return m.updateUser(id, func(u *User) { u.MustChangePassword = must })
}

func (m *Mem) SetUserTOTP(_ context.Context, id uint64, enabled bool, secret string) error {
	return m.updateUser(id, func(u *User) {
		u.TOTPEnabled = enabled
		u.TOTPSecret = secret
	})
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

// —— 平台管理员 ——

func (m *Mem) AddPlatformAdmin(_ context.Context, userID, grantedBy uint64) error {
	if userID == 0 {
		return ErrInvalidArgument
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[userID]
	if !ok {
		return ErrNotFound
	}
	if u.Disabled {
		return ErrUserDisabled
	}
	if _, ok := m.platformAdmins[userID]; ok {
		return ErrExists
	}
	m.platformAdmins[userID] = PlatformAdmin{UserID: userID, GrantedBy: grantedBy, CreatedAt: time.Now()}
	return nil
}

func (m *Mem) RemovePlatformAdmin(_ context.Context, userID uint64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.platformAdmins[userID]; !ok {
		return ErrNotFound
	}
	if len(m.platformAdmins) <= 1 {
		return ErrLastPlatformAdmin
	}
	delete(m.platformAdmins, userID)
	return nil
}

func (m *Mem) ListPlatformAdmins(_ context.Context) ([]PlatformAdmin, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]PlatformAdmin, 0, len(m.platformAdmins))
	for _, a := range m.platformAdmins {
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].UserID < out[j].UserID })
	return out, nil
}

func (m *Mem) IsPlatformAdmin(_ context.Context, userID uint64) (bool, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	_, ok := m.platformAdmins[userID]
	return ok, nil
}

// —— 用户令牌 ——

func (m *Mem) CreateUserToken(_ context.Context, t UserToken, tokenHash []byte) error {
	if t.UserID == 0 || !t.Kind.valid() || t.ExpiresAt.IsZero() {
		return ErrInvalidArgument
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.users[t.UserID]; !ok {
		return ErrNotFound
	}
	key := string(tokenHash)
	// 同 kind 旧令牌全部失效（resend/重新申请语义）；同一事务内完成。
	for id, mt := range m.userToken {
		if mt.tok.UserID == t.UserID && mt.tok.Kind == t.Kind {
			delete(m.userToken, id)
		}
	}
	for _, mt := range m.userToken {
		if mt.hash == key {
			return ErrExists
		}
	}
	if t.CreatedAt.IsZero() {
		t.CreatedAt = time.Now()
	}
	m.nextUT++
	t.ID = m.nextUT
	m.userToken[t.ID] = &memUserToken{tok: t, hash: key}
	return nil
}

func (m *Mem) ConsumeUserToken(_ context.Context, kind UserTokenKind, tokenHash []byte, now time.Time) (uint64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := string(tokenHash)
	for _, mt := range m.userToken {
		if mt.hash != key || mt.tok.Kind != kind {
			continue
		}
		if mt.tok.UsedAt != nil || !now.Before(mt.tok.ExpiresAt) {
			return 0, ErrNotFound
		}
		used := now
		mt.tok.UsedAt = &used
		return mt.tok.UserID, nil
	}
	return 0, ErrNotFound
}

func (m *Mem) DeleteUserTokens(_ context.Context, userID uint64, kind UserTokenKind) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, mt := range m.userToken {
		if mt.tok.UserID == userID && mt.tok.Kind == kind {
			delete(m.userToken, id)
		}
	}
	return nil
}

// —— 团队 ——

func (m *Mem) CreateTeamWithOwner(_ context.Context, team Team, ownerID uint64) (uint64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.createTeamWithOwnerLocked(team, ownerID)
}

func (m *Mem) CreateTeamWithOwnerCapped(_ context.Context, team Team, ownerID uint64, maxTeamsPerUser int) (uint64, error) {
	if ownerID == 0 {
		return 0, ErrInvalidArgument
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if maxTeamsPerUser > 0 {
		n := 0
		for _, members := range m.members {
			if _, ok := members[ownerID]; ok {
				n++
			}
		}
		if n >= maxTeamsPerUser {
			return 0, ErrLimit
		}
	}
	return m.createTeamWithOwnerLocked(team, ownerID)
}

func (m *Mem) createTeamWithOwnerLocked(team Team, ownerID uint64) (uint64, error) {
	if team.Slug == "" || ownerID == 0 {
		return 0, ErrInvalidArgument
	}
	if team.Kind == "" {
		team.Kind = TeamOrg
	}
	if team.Kind != TeamPersonal && team.Kind != TeamOrg {
		return 0, ErrInvalidArgument
	}
	if _, ok := m.users[ownerID]; !ok {
		return 0, ErrNotFound
	}
	if m.users[ownerID].Disabled {
		return 0, ErrUserDisabled
	}
	for _, t := range m.teams {
		if t.Slug == team.Slug {
			return 0, ErrExists
		}
	}
	if team.CreatedBy == 0 {
		team.CreatedBy = ownerID
	}
	m.nextTeam++
	team.ID = m.nextTeam
	if team.CreatedAt.IsZero() {
		team.CreatedAt = time.Now()
	}
	m.teams[team.ID] = team
	m.members[team.ID] = map[uint64]TeamMember{
		ownerID: {TeamID: team.ID, UserID: ownerID, Role: RoleOwner, JoinedAt: team.CreatedAt},
	}
	return team.ID, nil
}

func (m *Mem) GetTeam(_ context.Context, id uint64) (Team, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	t, ok := m.teams[id]
	if !ok {
		return Team{}, ErrNotFound
	}
	return t, nil
}

func (m *Mem) ListTeamsForUser(_ context.Context, userID uint64) ([]Team, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]Team, 0)
	for teamID, members := range m.members {
		if _, ok := members[userID]; ok {
			out = append(out, m.teams[teamID])
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (m *Mem) UpdateTeam(_ context.Context, id uint64, name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	t, ok := m.teams[id]
	if !ok {
		return ErrNotFound
	}
	t.Name = name
	m.teams[id] = t
	return nil
}

func (m *Mem) SetTeamSuspended(_ context.Context, id uint64, suspended bool, reason string, by uint64, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	t, ok := m.teams[id]
	if !ok {
		return ErrNotFound
	}
	if suspended {
		if at.IsZero() {
			at = time.Now()
		}
		t.SuspendedAt = &at
		t.SuspendedReason = reason
		t.SuspendedBy = by
	} else {
		t.SuspendedAt = nil
		t.SuspendedReason = ""
		t.SuspendedBy = 0
	}
	m.teams[id] = t
	return nil
}

func (m *Mem) DeleteTeam(_ context.Context, id uint64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.teams[id]; !ok {
		return ErrNotFound
	}
	for _, n := range m.networks {
		if n.TeamID == id {
			return ErrNotEmpty
		}
	}
	for _, mi := range m.invites {
		if mi.inv.TeamID == id && mi.inv.UsesLeft > 0 {
			return ErrNotEmpty
		}
	}
	// 仅允许删除"除 owner 外无其他成员"的团队（与 PG 行锁语义一致：整个
	// 检查与删除都在 m.mu 内完成）。
	for _, mem := range m.members[id] {
		if mem.Role != RoleOwner {
			return ErrNotEmpty
		}
	}
	delete(m.teams, id)
	delete(m.members, id)
	for iid, mi := range m.invites {
		if mi.inv.TeamID == id {
			delete(m.invites, iid)
			delete(m.inviteID, mi.hash)
		}
	}
	return nil
}

func (m *Mem) CreateTeamInvite(_ context.Context, inv TeamInvite, tokenHash []byte) (uint64, error) {
	if inv.TeamID == 0 || !memberRoleValid(inv.Role) || inv.ExpiresAt.IsZero() || inv.UsesLeft <= 0 {
		return 0, ErrInvalidArgument
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.teams[inv.TeamID]; !ok {
		return 0, ErrNotFound
	}
	return m.insertInviteLocked(inv, tokenHash)
}

func (m *Mem) insertInviteLocked(inv TeamInvite, tokenHash []byte) (uint64, error) {
	key := string(tokenHash)
	if _, ok := m.inviteID[key]; ok {
		return 0, ErrExists
	}
	m.nextInv++
	inv.ID = m.nextInv
	if inv.CreatedAt.IsZero() {
		inv.CreatedAt = time.Now()
	}
	mi := &memInvite{inv: inv, hash: key}
	m.invites[inv.ID] = mi
	m.inviteID[key] = mi
	return inv.ID, nil
}

func (m *Mem) CreateTeamInviteCapped(_ context.Context, inv TeamInvite, tokenHash []byte, maxPending int) (uint64, error) {
	if inv.TeamID == 0 || !memberRoleValid(inv.Role) || inv.ExpiresAt.IsZero() || inv.UsesLeft <= 0 {
		return 0, ErrInvalidArgument
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.teams[inv.TeamID]; !ok {
		return 0, ErrNotFound
	}
	if key := string(tokenHash); m.inviteID[key] != nil {
		return 0, ErrExists
	}
	if maxPending > 0 {
		n := 0
		for _, mi := range m.invites {
			if mi.inv.TeamID == inv.TeamID && mi.inv.UsesLeft > 0 {
				n++
			}
		}
		if n >= maxPending {
			return 0, ErrLimit
		}
	}
	return m.insertInviteLocked(inv, tokenHash)
}

func (m *Mem) ListTeamInvites(_ context.Context, teamID uint64) ([]TeamInvite, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if _, ok := m.teams[teamID]; !ok {
		return nil, ErrNotFound
	}
	out := make([]TeamInvite, 0)
	for _, mi := range m.invites {
		if mi.inv.TeamID == teamID {
			out = append(out, mi.inv)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (m *Mem) DeleteTeamInvite(_ context.Context, teamID, inviteID uint64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	mi, ok := m.invites[inviteID]
	if !ok || mi.inv.TeamID != teamID {
		return ErrNotFound
	}
	delete(m.invites, inviteID)
	delete(m.inviteID, mi.hash)
	return nil
}

func (m *Mem) AcceptTeamInvite(_ context.Context, tokenHash []byte, userID uint64, now time.Time,
	maxMembers, maxTeams int, capped bool) (TeamInvite, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	mi, ok := m.inviteID[string(tokenHash)]
	if !ok {
		return TeamInvite{}, false, ErrNotFound
	}
	u, ok := m.users[userID]
	if !ok {
		return TeamInvite{}, false, ErrNotFound
	}
	if u.Disabled {
		return TeamInvite{}, false, ErrUserDisabled
	}
	inv := mi.inv
	if !now.Before(inv.ExpiresAt) {
		return TeamInvite{}, false, ErrTokenExpired
	}
	// 已是成员：幂等成功，不扣减 uses（即使邀请已被他人用尽）。
	if _, member := m.members[inv.TeamID][userID]; member {
		return inv, true, nil
	}
	if capped && maxTeams > 0 {
		n := 0
		for _, members := range m.members {
			if _, ok := members[userID]; ok {
				n++
			}
		}
		if n >= maxTeams {
			return TeamInvite{}, false, ErrLimit
		}
	}
	if capped && maxMembers > 0 && len(m.members[inv.TeamID]) >= maxMembers {
		return TeamInvite{}, false, ErrLimit
	}
	if inv.UsesLeft <= 0 {
		return TeamInvite{}, false, ErrTokenExhausted
	}
	m.members[inv.TeamID][userID] = TeamMember{
		TeamID: inv.TeamID, UserID: userID, Role: inv.Role, JoinedAt: now,
	}
	mi.inv.UsesLeft--
	inv.UsesLeft--
	return inv, false, nil
}

func (m *Mem) CountTeamInvites(_ context.Context, teamID uint64) (int, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if _, ok := m.teams[teamID]; !ok {
		return 0, ErrNotFound
	}
	n := 0
	for _, mi := range m.invites {
		if mi.inv.TeamID == teamID && mi.inv.UsesLeft > 0 {
			n++
		}
	}
	return n, nil
}

func (m *Mem) ListTeamMembers(_ context.Context, teamID uint64) ([]TeamMember, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if _, ok := m.teams[teamID]; !ok {
		return nil, ErrNotFound
	}
	out := make([]TeamMember, 0, len(m.members[teamID]))
	for _, mem := range m.members[teamID] {
		out = append(out, mem)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].UserID < out[j].UserID })
	return out, nil
}

func (m *Mem) GetTeamMember(_ context.Context, teamID, userID uint64) (TeamMember, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	mem, ok := m.members[teamID][userID]
	if !ok {
		return TeamMember{}, ErrNotFound
	}
	return mem, nil
}

func (m *Mem) AddTeamMember(_ context.Context, teamID, userID uint64, role TeamRole) error {
	if !memberRoleValid(role) {
		if role == RoleOwner {
			return ErrOwnerImmutable
		}
		return ErrInvalidArgument
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.teams[teamID]; !ok {
		return ErrNotFound
	}
	if _, ok := m.users[userID]; !ok {
		return ErrNotFound
	}
	if _, ok := m.members[teamID][userID]; ok {
		return ErrExists
	}
	m.members[teamID][userID] = TeamMember{TeamID: teamID, UserID: userID, Role: role, JoinedAt: time.Now()}
	return nil
}

func (m *Mem) AddTeamMemberCapped(_ context.Context, teamID, userID uint64, role TeamRole, maxMembers int) error {
	if !memberRoleValid(role) {
		if role == RoleOwner {
			return ErrOwnerImmutable
		}
		return ErrInvalidArgument
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.teams[teamID]; !ok {
		return ErrNotFound
	}
	if _, ok := m.users[userID]; !ok {
		return ErrNotFound
	}
	if _, ok := m.members[teamID][userID]; ok {
		return ErrExists
	}
	if maxMembers > 0 && len(m.members[teamID]) >= maxMembers {
		return ErrLimit
	}
	m.members[teamID][userID] = TeamMember{TeamID: teamID, UserID: userID, Role: role, JoinedAt: time.Now()}
	return nil
}

func (m *Mem) SetTeamMemberRole(_ context.Context, teamID, userID uint64, role TeamRole) error {
	if !memberRoleValid(role) {
		if role == RoleOwner {
			return ErrOwnerImmutable
		}
		return ErrInvalidArgument
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	mem, ok := m.members[teamID][userID]
	if !ok {
		return ErrNotFound
	}
	if mem.Role == RoleOwner {
		return ErrOwnerImmutable
	}
	mem.Role = role
	m.members[teamID][userID] = mem
	return nil
}

func (m *Mem) RemoveTeamMember(_ context.Context, teamID, userID uint64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	mem, ok := m.members[teamID][userID]
	if !ok {
		return ErrNotFound
	}
	if mem.Role == RoleOwner {
		return ErrOwnerImmutable
	}
	delete(m.members[teamID], userID)
	return nil
}

func (m *Mem) TransferTeamOwner(_ context.Context, teamID, newOwnerID uint64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.teams[teamID]; !ok {
		return ErrNotFound
	}
	target, ok := m.members[teamID][newOwnerID]
	if !ok {
		return ErrNotFound
	}
	u, ok := m.users[newOwnerID]
	if !ok {
		return ErrNotFound
	}
	if u.Disabled {
		return ErrUserDisabled
	}
	// 先降旧 owner，再升目标：任意时刻不存在 0/2 个 owner。
	for uid, mem := range m.members[teamID] {
		if mem.Role == RoleOwner && uid != newOwnerID {
			mem.Role = RoleAdmin
			m.members[teamID][uid] = mem
		}
	}
	target.Role = RoleOwner
	m.members[teamID][newOwnerID] = target
	return nil
}

func (m *Mem) CountUserTeams(_ context.Context, userID uint64) (int, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	n := 0
	for _, members := range m.members {
		if _, ok := members[userID]; ok {
			n++
		}
	}
	return n, nil
}

func (m *Mem) CountTeamMembers(_ context.Context, teamID uint64) (int, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.members[teamID]), nil
}

func (m *Mem) ListTeams(_ context.Context) ([]Team, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]Team, 0, len(m.teams))
	for _, t := range m.teams {
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (m *Mem) ListTeamOwners(_ context.Context) ([]TeamMember, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []TeamMember
	for _, members := range m.members {
		for _, mem := range members {
			if mem.Role == RoleOwner {
				out = append(out, mem)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].TeamID < out[j].TeamID })
	return out, nil
}

func (m *Mem) DeleteTokensCreatedBy(_ context.Context, teamID, userID uint64) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for id, mt := range m.tokens {
		if mt.tok.CreatedBy != userID {
			continue
		}
		if net, ok := m.networks[mt.tok.NetworkUID]; ok && net.TeamID == teamID {
			delete(m.tokens, id)
			delete(m.tokenIdx, mt.hash)
			n++
		}
	}
	return n, nil
}

func (m *Mem) DeleteTokensForTeam(_ context.Context, teamID uint64) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for id, mt := range m.tokens {
		if net, ok := m.networks[mt.tok.NetworkUID]; ok && net.TeamID == teamID {
			delete(m.tokens, id)
			delete(m.tokenIdx, mt.hash)
			n++
		}
	}
	return n, nil
}

// RevokeTeamNodes 删除团队全部网络的节点/路由/known_peers/节点配置/enroll
// token（写锁即事务边界），递增 revision。返回删除的节点数。
func (m *Mem) RevokeTeamNodes(_ context.Context, teamID uint64) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.teams[teamID]; !ok {
		return 0, ErrNotFound
	}
	inTeam := make(map[uint64]bool)
	for uid, n := range m.networks {
		if n.TeamID == teamID {
			inTeam[uid] = true
		}
	}
	nodes := 0
	for id, n := range m.nodes {
		if inTeam[n.NetworkUID] {
			delete(m.nodes, id)
			nodes++
		}
	}
	for id, c := range m.nodeConfigs {
		if inTeam[c.networkUID] {
			delete(m.nodeConfigs, id)
		}
	}
	for id, k := range m.known {
		if inTeam[k.NetworkUID] {
			delete(m.known, id)
		}
	}
	for id, mt := range m.tokens {
		if inTeam[mt.tok.NetworkUID] {
			delete(m.tokens, id)
			delete(m.tokenIdx, mt.hash)
		}
	}
	m.revision++
	return nodes, nil
}

func (m *Mem) DeleteTeamInvitesCreatedBy(_ context.Context, teamID, userID uint64) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for id, mi := range m.invites {
		if mi.inv.TeamID == teamID && mi.inv.CreatedBy == userID {
			delete(m.invites, id)
			delete(m.inviteID, mi.hash)
			n++
		}
	}
	return n, nil
}

func (m *Mem) DeleteTeamInvites(_ context.Context, teamID uint64) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for id, mi := range m.invites {
		if mi.inv.TeamID == teamID {
			delete(m.invites, id)
			delete(m.inviteID, mi.hash)
			n++
		}
	}
	return n, nil
}

// —— API Token ——

func (m *Mem) CreateAPITokenCapped(_ context.Context, tok APIToken, tokenHash []byte, maxPerUserTeam int) (uint64, error) {
	if tok.UserID == 0 || tok.TeamID == 0 {
		return 0, ErrInvalidArgument
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.users[tok.UserID]; !ok {
		return 0, ErrNotFound
	}
	if _, ok := m.teams[tok.TeamID]; !ok {
		return 0, ErrNotFound
	}
	if maxPerUserTeam > 0 {
		n := 0
		for _, at := range m.apiTokens {
			if at.tok.UserID == tok.UserID && at.tok.TeamID == tok.TeamID {
				n++
			}
		}
		if n >= maxPerUserTeam {
			return 0, ErrLimit
		}
	}
	key := string(tokenHash)
	if _, ok := m.apiTokenIdx[key]; ok {
		return 0, ErrExists
	}
	m.nextAPITok++
	tok.ID = m.nextAPITok
	if tok.CreatedAt.IsZero() {
		tok.CreatedAt = time.Now()
	}
	if tok.ExpiresAt != nil {
		t := *tok.ExpiresAt
		tok.ExpiresAt = &t
	}
	if tok.LastUsedAt != nil {
		t := *tok.LastUsedAt
		tok.LastUsedAt = &t
	}
	mat := &memAPIToken{tok: tok, hash: key}
	m.apiTokens[tok.ID] = mat
	m.apiTokenIdx[key] = mat
	return tok.ID, nil
}

func (m *Mem) ListAPITokens(_ context.Context, userID, teamID uint64) ([]APIToken, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]APIToken, 0)
	for _, at := range m.apiTokens {
		if at.tok.UserID == userID && at.tok.TeamID == teamID {
			out = append(out, cloneAPIToken(at.tok))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (m *Mem) DeleteAPIToken(_ context.Context, userID, teamID, id uint64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	at, ok := m.apiTokens[id]
	if !ok || at.tok.UserID != userID || at.tok.TeamID != teamID {
		return ErrNotFound
	}
	delete(m.apiTokens, id)
	delete(m.apiTokenIdx, at.hash)
	return nil
}

func (m *Mem) GetAPITokenByHash(_ context.Context, tokenHash []byte) (APIToken, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	at, ok := m.apiTokenIdx[string(tokenHash)]
	if !ok {
		return APIToken{}, ErrNotFound
	}
	return cloneAPIToken(at.tok), nil
}

func (m *Mem) TouchAPIToken(_ context.Context, id uint64, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	mat, ok := m.apiTokens[id]
	if !ok {
		return ErrNotFound
	}
	t := at
	mat.tok.LastUsedAt = &t
	return nil
}

func (m *Mem) DeleteAPITokensForUser(_ context.Context, userID uint64) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for id, at := range m.apiTokens {
		if at.tok.UserID == userID {
			delete(m.apiTokens, id)
			delete(m.apiTokenIdx, at.hash)
			n++
		}
	}
	return n, nil
}

func (m *Mem) DeleteAPITokensForUserTeam(_ context.Context, userID, teamID uint64) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for id, at := range m.apiTokens {
		if at.tok.UserID == userID && at.tok.TeamID == teamID {
			delete(m.apiTokens, id)
			delete(m.apiTokenIdx, at.hash)
			n++
		}
	}
	return n, nil
}

func (m *Mem) DeleteAPITokensForTeam(_ context.Context, teamID uint64) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for id, at := range m.apiTokens {
		if at.tok.TeamID == teamID {
			delete(m.apiTokens, id)
			delete(m.apiTokenIdx, at.hash)
			n++
		}
	}
	return n, nil
}

func cloneAPIToken(t APIToken) APIToken {
	if t.ExpiresAt != nil {
		v := *t.ExpiresAt
		t.ExpiresAt = &v
	}
	if t.LastUsedAt != nil {
		v := *t.LastUsedAt
		t.LastUsedAt = &v
	}
	return t
}

// —— TOTP 恢复码 ——

func (m *Mem) SetUserRecoveryCodes(_ context.Context, userID uint64, codeHashes [][]byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.users[userID]; !ok {
		return ErrNotFound
	}
	codes := make(map[string]*time.Time, len(codeHashes))
	for _, h := range codeHashes {
		codes[string(h)] = nil
	}
	m.recovery[userID] = codes
	return nil
}

func (m *Mem) ConsumeRecoveryCode(_ context.Context, userID uint64, codeHash []byte, now time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	codes := m.recovery[userID]
	used, ok := codes[string(codeHash)]
	if !ok || used != nil {
		return ErrNotFound
	}
	t := now
	codes[string(codeHash)] = &t
	return nil
}

func (m *Mem) DeleteUserRecoveryCodes(_ context.Context, userID uint64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.recovery, userID)
	return nil
}

// —— 未验证账号清理 ——

// DeleteUnverifiedUsersBefore 删除 email_verified=false 且 created_at<before 的用户。
// 决策：
//   - 仍是任一非个人团队 owner 的用户跳过（删除会产生无 owner 团队，破坏启动
//     不变量；这类用户交由人工/平台处理）。
//   - 其拥有的个人团队（连同网络与级联资源）一并删除：个人团队按设计单成员，
//     未验证用户也无法通过业务 API 邀请他人，因此不会踢出其他成员。
//   - 其余团队成员关系/FK 引用按 PG 语义级联或置空（created_by → 0）。
//   - 审计保留（不随用户删除）。
func (m *Mem) DeleteUnverifiedUsersBefore(_ context.Context, before time.Time) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var candidates []uint64
	for id, u := range m.users {
		if u.EmailVerified || !u.CreatedAt.Before(before) {
			continue
		}
		if _, isAdmin := m.platformAdmins[id]; isAdmin {
			// 平台管理员不参与未验证清理（最后一个管理员不可被隐式删除）。
			continue
		}
		ownsOrg := false
		for teamID, members := range m.members {
			if mem, ok := members[id]; ok && mem.Role == RoleOwner && m.teams[teamID].Kind != TeamPersonal {
				ownsOrg = true
				break
			}
		}
		if !ownsOrg {
			candidates = append(candidates, id)
		}
	}
	sort.Slice(candidates, func(i, j int) bool { return candidates[i] < candidates[j] })

	for _, id := range candidates {
		// 删除该用户拥有的个人团队（连同其网络；个人团队正常情况下无网络，
		// 这里为防御不一致数据而级联清理）。
		for teamID, members := range m.members {
			mem, ok := members[id]
			if !ok || mem.Role != RoleOwner || m.teams[teamID].Kind != TeamPersonal {
				continue
			}
			var netUIDs []uint64
			for uid, n := range m.networks {
				if n.TeamID == teamID {
					netUIDs = append(netUIDs, uid)
				}
			}
			for _, uid := range netUIDs {
				m.deleteNetworkLocked(uid)
			}
			m.deleteTeamCascadeLocked(teamID)
		}
		delete(m.users, id)
		for tid, mt := range m.userToken {
			if mt.tok.UserID == id {
				delete(m.userToken, tid)
			}
		}
		delete(m.recovery, id)
		for tid, at := range m.apiTokens {
			if at.tok.UserID == id {
				delete(m.apiTokens, tid)
				delete(m.apiTokenIdx, at.hash)
			}
		}
		for _, members := range m.members {
			delete(members, id)
		}
		// PG 外键为 ON DELETE SET NULL：与用户关联的创建者引用置 0。
		for _, mt := range m.tokens {
			if mt.tok.CreatedBy == id {
				mt.tok.CreatedBy = 0
			}
		}
		for _, mi := range m.invites {
			if mi.inv.CreatedBy == id {
				mi.inv.CreatedBy = 0
			}
		}
		for tid, t := range m.teams {
			if t.CreatedBy == id {
				t.CreatedBy = 0
				m.teams[tid] = t
			}
		}
	}
	return len(candidates), nil
}

// deleteTeamCascadeLocked 删除团队及其成员/邀请/API Token（调用方持写锁）。
func (m *Mem) deleteTeamCascadeLocked(teamID uint64) {
	delete(m.teams, teamID)
	delete(m.members, teamID)
	for iid, mi := range m.invites {
		if mi.inv.TeamID == teamID {
			delete(m.invites, iid)
			delete(m.inviteID, mi.hash)
		}
	}
	for tid, at := range m.apiTokens {
		if at.tok.TeamID == teamID {
			delete(m.apiTokens, tid)
			delete(m.apiTokenIdx, at.hash)
		}
	}
}

func (m *Mem) AppendAudit(_ context.Context, ev AuditEvent) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, err := m.appendAuditLocked(ev)
	return err
}

// appendAuditLocked 在写锁内串行链化：seq+1、prev=链头、hash=sha256(prev||canonical)。
func (m *Mem) appendAuditLocked(ev AuditEvent) (AuditEvent, error) {
	ev, scopeID, err := normalizeAuditEvent(ev)
	if err != nil {
		return AuditEvent{}, err
	}
	detail, err := cloneAuditDetail(ev.Detail)
	if err != nil {
		return AuditEvent{}, err
	}
	ev.Detail = detail

	key := auditHeadKey(ev.Scope, scopeID)
	head := m.auditHeads[key]
	var prev []byte
	seq := int64(1)
	if head.lastSeq > 0 {
		seq = head.lastSeq + 1
		prev = normalizeHash(head.lastHash)
	}
	ev.ChainSeq = seq
	ev.HashVersion = auditHashVersionV1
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
	m.auditHeads[key] = memAuditHead{
		lastHash: ev.Hash, lastSeq: seq, hashVersion: auditHashVersionV1,
	}
	return ev, nil
}

func (m *Mem) AppendAuditOutbox(_ context.Context, ev AuditEvent) error {
	ev, scopeID, err := normalizeAuditEvent(ev)
	if err != nil {
		return err
	}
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
		id: m.nextOutbox, scopeID: scopeID, payload: ev,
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

// verifyAuditLocked 要求调用方持有读锁；legacy 行（hash_version=0 或
// chain_seq 为空）不参与校验。
func (m *Mem) verifyAuditLocked(scope string, scopeID uint64) []AuditBreak {
	var rows []AuditEvent
	for _, ev := range m.audit {
		if ev.HashVersion <= 0 || ev.ChainSeq <= 0 {
			continue
		}
		if ev.Scope != scope || auditScopeID(ev.Scope, ev.TeamID) != scopeID {
			continue
		}
		rows = append(rows, ev)
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].ChainSeq < rows[j].ChainSeq })

	v := newAuditVerifier(scope, scopeID)
	for _, ev := range rows {
		raw, err := auditRowsDetailRaw(ev)
		if err != nil {
			v.addBreak(ev, AuditBreakHash, "canonicalize: "+err.Error())
			continue
		}
		v.add(ev, raw)
	}
	head, ok := m.auditHeads[auditHeadKey(scope, scopeID)]
	var hp *auditHead
	if ok {
		hp = &auditHead{LastHash: head.lastHash, LastSeq: head.lastSeq, HashVersion: head.hashVersion}
	}
	return v.finish(hp)
}

func (m *Mem) VerifyAudit(_ context.Context, scope string, scopeID uint64) ([]AuditBreak, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.verifyAuditLocked(scope, scopeID), nil
}

func (m *Mem) VerifyAll(_ context.Context) ([]AuditBreak, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	type chainRef struct {
		scope   string
		scopeID uint64
	}
	refs := make(map[string]chainRef)
	for key := range m.auditHeads {
		scope, scopeID := parseAuditHeadKey(key)
		refs[key] = chainRef{scope, scopeID}
	}
	for _, ev := range m.audit {
		if ev.HashVersion > 0 && ev.ChainSeq > 0 {
			refs[auditHeadKey(ev.Scope, auditScopeID(ev.Scope, ev.TeamID))] =
				chainRef{ev.Scope, auditScopeID(ev.Scope, ev.TeamID)}
		}
	}
	ordered := make([]string, 0, len(refs))
	for key := range refs {
		ordered = append(ordered, key)
	}
	sort.Strings(ordered)
	var breaks []AuditBreak
	for _, key := range ordered {
		ref := refs[key]
		breaks = append(breaks, m.verifyAuditLocked(ref.scope, ref.scopeID)...)
	}
	return breaks, nil
}

// matchAuditRange 判断事件是否落在导出范围内（scope/team/from/to/after_id）。
func matchAuditRange(ev AuditEvent, f AuditRangeFilter) bool {
	if f.Scope != "" && ev.Scope != f.Scope {
		return false
	}
	if f.TeamID != 0 && ev.TeamID != f.TeamID {
		return false
	}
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

func (m *Mem) ListTeamAudit(_ context.Context, teamID uint64, limit int, beforeID uint64) ([]AuditEvent, error) {
	limit = clampAuditLimit(limit)
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]AuditEvent, 0)
	for _, ev := range m.audit {
		if ev.TeamID != teamID || teamID == 0 { // teamID=0 为账户级，团队查询不得返回
			continue
		}
		if beforeID > 0 && ev.ID >= beforeID {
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

func (m *Mem) ListAudit(_ context.Context, f AuditFilter) ([]AuditEvent, error) {
	limit := clampAuditLimit(f.Limit)
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]AuditEvent, 0)
	for _, ev := range m.audit {
		if f.Scope != "" && ev.Scope != f.Scope {
			continue
		}
		if f.TeamID != 0 && ev.TeamID != f.TeamID {
			continue
		}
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
