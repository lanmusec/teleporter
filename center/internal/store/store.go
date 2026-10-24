package store

import (
	"context"
	"errors"
	"time"

	"github.com/lanmusec/teleporter/shared/proxyacl"
)

// Network 是组网：单租户部署下的资源隔离单元，网关单归属，网络之间不可
// 发现/不可路由。UID 是内部唯一标识（所有内部引用一律用 UID）；ID（slug）
// 全局唯一，用于 URL/API 寻址。OwnerUserID 是创建者（网络 owner）。
// DefaultConfig 是网络默认业务配置（建网时种子化为系统默认），对网内所有
// 未被节点覆盖的项生效；ConfigRevision 随默认配置变更递增。
type Network struct {
	UID            uint64     `json:"-"` // 内部标识，不出现在 API 响应
	ID             string     `json:"id"`
	Name           string     `json:"name"`
	OwnerUserID    uint64     `json:"owner_user_id"`
	CreatedAt      time.Time  `json:"created_at"`
	DefaultConfig  NodeConfig `json:"default_config"`
	ConfigRevision uint64     `json:"config_revision"`
}

// NetworkMember 是网络的只读成员：可查看网络资源，不能写。Role 由
// （全局用户角色, 网络 owner）在 HTTP 层推导，成员表不存角色。
type NetworkMember struct {
	NetworkUID uint64    `json:"network_uid"`
	UserID     uint64    `json:"user_id"`
	AddedBy    uint64    `json:"added_by,omitempty"`
	AddedAt    time.Time `json:"added_at"`
	// Username 是读取时的反规范化字段（列表展示用），不参与写入。
	Username string `json:"username,omitempty"`
}

// NodeConfig 是中心下发的完整业务配置（网络默认配置与节点生效配置共用此形状）。
// 字段与注册协议 NodeConfig 对齐；中继字段对网关无意义（反之亦然）。
type NodeConfig struct {
	EgressCIDRs         []string `json:"egress_cidrs"`
	RenewIntervalSec    uint32   `json:"renew_interval_sec"`
	ProxyMaxStreams     uint32   `json:"proxy_max_streams"`
	ProxyIdleTimeoutSec uint32   `json:"proxy_idle_timeout_sec"`
	ProxyUDPEnabled     bool     `json:"proxy_udp_enabled"`
	Region              string   `json:"region"`
	MaxReservations     uint32   `json:"max_reservations"`
	// 中继单电路限额：0 表示不限制，且 duration 与 data 必须同时为 0 或同时为正。
	CircuitDurationSec uint32 `json:"circuit_duration_sec"`
	CircuitDataBytes   uint64 `json:"circuit_data_bytes"`
}

// SystemDefaultConfig 是系统默认业务配置（建网种子与中继种子同源）。
// 中继限额默认关闭（0/0），避免长连接与大流量经中继兜底时被周期性重置。
func SystemDefaultConfig() NodeConfig {
	return NodeConfig{
		RenewIntervalSec:    20,
		ProxyMaxStreams:     256,
		ProxyIdleTimeoutSec: 300,
		ProxyUDPEnabled:     true,
		MaxReservations:     4096,
		CircuitDurationSec:  0,
		CircuitDataBytes:    0,
	}
}

// NodeConfigOverride 是节点级覆盖：nil 指针 = 未覆盖（沿用网络默认/节点记录），
// 支持"只改某一项"。EgressCIDRs 非空时覆盖节点声明的出口网段。
type NodeConfigOverride struct {
	EgressCIDRs         []string `json:"egress_cidrs,omitempty"`
	RenewIntervalSec    *uint32  `json:"renew_interval_sec,omitempty"`
	ProxyMaxStreams     *uint32  `json:"proxy_max_streams,omitempty"`
	ProxyIdleTimeoutSec *uint32  `json:"proxy_idle_timeout_sec,omitempty"`
	ProxyUDPEnabled     *bool    `json:"proxy_udp_enabled,omitempty"`
	Region              *string  `json:"region,omitempty"`
	MaxReservations     *uint32  `json:"max_reservations,omitempty"`
	CircuitDurationSec  *uint32  `json:"circuit_duration_sec,omitempty"`
	CircuitDataBytes    *uint64  `json:"circuit_data_bytes,omitempty"`
}

// RelayConfig 是中继业务配置（中心权威；中继不再自报 region/配额）。
type RelayConfig struct {
	Region             string `json:"region"`
	MaxReservations    uint32 `json:"max_reservations"`
	CircuitDurationSec uint32 `json:"circuit_duration_sec"`
	CircuitDataBytes   uint64 `json:"circuit_data_bytes"`
}

func SystemDefaultRelayConfig() RelayConfig {
	return RelayConfig{
		Region:             "default",
		MaxReservations:    4096,
		CircuitDurationSec: 0,
		CircuitDataBytes:   0,
	}
}

// MergeNodeConfig 合成节点生效配置：网络默认配置 ⊕ 节点覆盖（nil = 未覆盖）。
// 出口网段来源：节点覆盖 > 节点记录（recordEgress）> 空。
func MergeNodeConfig(base NodeConfig, ov NodeConfigOverride, recordEgress []string) NodeConfig {
	out := base
	if ov.RenewIntervalSec != nil {
		out.RenewIntervalSec = *ov.RenewIntervalSec
	}
	if ov.ProxyMaxStreams != nil {
		out.ProxyMaxStreams = *ov.ProxyMaxStreams
	}
	if ov.ProxyIdleTimeoutSec != nil {
		out.ProxyIdleTimeoutSec = *ov.ProxyIdleTimeoutSec
	}
	if ov.ProxyUDPEnabled != nil {
		out.ProxyUDPEnabled = *ov.ProxyUDPEnabled
	}
	if ov.Region != nil {
		out.Region = *ov.Region
	}
	if ov.MaxReservations != nil {
		out.MaxReservations = *ov.MaxReservations
	}
	if ov.CircuitDurationSec != nil {
		out.CircuitDurationSec = *ov.CircuitDurationSec
	}
	if ov.CircuitDataBytes != nil {
		out.CircuitDataBytes = *ov.CircuitDataBytes
	}
	egress := recordEgress
	if len(ov.EgressCIDRs) > 0 {
		egress = ov.EgressCIDRs
	}
	if egress == nil {
		egress = []string{}
	}
	out.EgressCIDRs = append([]string(nil), egress...)
	return out
}

type Node struct {
	PeerID        string    `json:"peer_id"`
	NetworkUID    uint64    `json:"network_uid"`
	Addrs         []string  `json:"addrs"`
	RelayAddrs    []string  `json:"relay_addrs"`
	EgressCIDRs   []string  `json:"egress_cidrs"`
	ProxyEnabled  bool      `json:"proxy_enabled"`
	ProxyProtocol string    `json:"proxy_protocol"`
	Version       string    `json:"version"`
	LastSeen      time.Time `json:"last_seen"`
	// AppliedConfigRevision 是节点最新上报的已应用配置版本（0 = 未报告）；
	// RestartPending 表示节点存在须重启才能生效的配置变更（控制台标记）。
	AppliedConfigRevision uint64 `json:"applied_config_revision"`
	RestartPending        bool   `json:"restart_pending"`
}

// Relay 是中继节点的登记记录。
type Relay struct {
	PeerID          string    `json:"peer_id"`
	Addrs           []string  `json:"addrs"`
	Region          string    `json:"region"`
	MaxReservations uint32    `json:"max_reservations"`
	LastSeen        time.Time `json:"last_seen"`
}

// Token 是入网令牌（enroll token）。明文仅生成时返回一次，服务端只存 sha256。
// CreatedBy 是签发者用户 ID；0 表示未知（存量令牌）。
type Token struct {
	ID         string    `json:"id"`
	NetworkUID uint64    `json:"network_uid"`
	CreatedBy  uint64    `json:"created_by,omitempty"`
	ExpiresAt  time.Time `json:"expires_at"`
	UsesLeft   int       `json:"uses_left"`
	UsedBy     []string  `json:"used_by"` // 使用过该令牌的 PeerID（按使用顺序）
	CreatedAt  time.Time `json:"created_at"`
}

// KnownPeer 是"曾入网"凭据：首次入网时由中心绑定身份与归属；
// 删除即吊销（再入网须新 token）。不随租约过期。
type KnownPeer struct {
	PeerID          string    `json:"peer_id"`
	NetworkUID      uint64    `json:"network_uid"`
	FirstEnrolledAt time.Time `json:"first_enrolled_at"`
}

// ClientDevice 是 PC 客户端设备（账号密码首次绑定后，以设备密钥续签）。
// status=revoked 后网关拒绝该设备的新代理连接；撤销 epoch 随网关 Sync 下发。
const (
	ClientDeviceActive  = "active"
	ClientDeviceRevoked = "revoked"
)

type ClientDevice struct {
	ID         uint64     `json:"id"`
	UserID     uint64     `json:"user_id"`
	PeerID     string     `json:"peer_id"`
	Name       string     `json:"name"`
	Platform   string     `json:"platform"`
	Status     string     `json:"status"`
	CreatedAt  time.Time  `json:"created_at"`
	LastSeenAt time.Time  `json:"last_seen_at"`
	RevokedAt  *time.Time `json:"revoked_at,omitempty"`
}

// —— 用户 ——

// 全局用户角色：admin 是系统管理员，user 是普通用户（可创建网络并成为 owner）。
const (
	UserRoleAdmin = "admin"
	UserRoleUser  = "user"
)

// ValidUserRole 报告 role 是否为合法全局用户角色。
func ValidUserRole(role string) bool {
	return role == UserRoleAdmin || role == UserRoleUser
}

type User struct {
	ID                 uint64    `json:"id"`
	Username           string    `json:"username"`
	PasswordHash       string    `json:"-"`
	Role               string    `json:"role"`
	MustChangePassword bool      `json:"must_change_password"`
	Disabled           bool      `json:"disabled"`
	CreatedAt          time.Time `json:"created_at"`
	UpdatedAt          time.Time `json:"updated_at"`
	LastLoginAt        time.Time `json:"last_login_at"`
}

// AuditEvent 是一条 append-only 审计记录。单租户部署只有一条全局哈希链；
// ID 由存储分配（单调递增），用于分页。ChainSeq/HashVersion/PrevHash/Hash
// 是链字段，HashVersion=2 是本版本唯一的规范；审计历史在 0017 迁移中重置。
type AuditEvent struct {
	ID          uint64         `json:"id"`
	At          time.Time      `json:"at"`
	ActorUserID uint64         `json:"actor_user_id,omitempty"`
	Actor       string         `json:"actor"`
	Roles       []string       `json:"roles"`
	Method      string         `json:"method"`
	Action      string         `json:"action"`
	Target      string         `json:"target"`
	Detail      map[string]any `json:"detail,omitempty"`
	IP          string         `json:"ip"`

	ChainSeq    int64  `json:"chain_seq,omitempty"`
	HashVersion int    `json:"hash_version"`
	PrevHash    []byte `json:"prev_hash,omitempty"`
	Hash        []byte `json:"hash,omitempty"`
}

// AuditBreak 是全局哈希链校验发现的一处断点/不一致（RowID=0 表示链尾/链头缺失）。
type AuditBreak struct {
	RowID  uint64 `json:"row_id,omitempty"`
	Seq    int64  `json:"seq"`
	Kind   string `json:"kind"`
	Detail string `json:"detail,omitempty"`
}

// AuditBreak 的 Kind 取值。
const (
	AuditBreakMissingSeq  = "missing_seq"
	AuditBreakPrevHash    = "prev_hash_mismatch"
	AuditBreakHash        = "hash_mismatch"
	AuditBreakHead        = "head_mismatch"
	AuditBreakHashVersion = "unsupported_hash_version"
)

// AuditRangeFilter 是导出用范围查询条件：From/To 为零值表示不限；
// AfterID 用于按 id 升序流式分页。
type AuditRangeFilter struct {
	From    time.Time
	To      time.Time
	AfterID uint64
	Limit   int
}

// AuditFilter 是全局审计查询条件（零值字段不参与过滤）。
type AuditFilter struct {
	Actor    string
	Action   string
	Limit    int
	BeforeID uint64
}

var ErrNotFound = errors.New("store: not found")

// ErrExists 表示目标（如组网 slug、用户名、网络成员）已存在。
var ErrExists = errors.New("store: already exists")

// ErrTokenExpired / ErrTokenExhausted 是令牌校验失败的分类结果。
var (
	ErrTokenExpired   = errors.New("store: token expired")
	ErrTokenExhausted = errors.New("store: token exhausted")
)

// ErrInvalidArgument 表示必填字段缺失或取值非法。
var ErrInvalidArgument = errors.New("store: invalid argument")

// ErrUserDisabled 表示目标用户已被禁用（如不能成为网络成员）。
var ErrUserDisabled = errors.New("store: user is disabled")

// ErrLastAdmin 表示操作会移除最后一个启用的系统管理员。计数与写入在同一
// 事务/锁内完成（last-admin invariant）。
var ErrLastAdmin = errors.New("store: last enabled admin cannot be removed")

// ErrDeviceRevoked 表示设备已被吊销，不能重新绑定或续签。
var ErrDeviceRevoked = errors.New("store: client device revoked")

// 审计查询分页：limit 缺省 100，硬上限 500（防止一次拉取过多）。
const (
	defaultAuditLimit = 100
	maxAuditLimit     = 500
)

// 审计范围导出分页：单批缺省 500、上限 1000；outbox 分发单轮缺省 100。
// auditOutboxMaxAttempts 是 outbox 行最大尝试次数：达到上限后不再自动重试
// （避免毒行永久占用每轮分发额度、饿死后续行）；该行保持 pending 且
// last_error 保留最后错误，需人工排查后修复 payload 或重置 attempts。
const (
	defaultAuditRangeLimit  = 500
	maxAuditRangeLimit      = 1000
	defaultAuditOutboxBatch = 100
	auditOutboxMaxAttempts  = 20
)

func clampAuditLimit(limit int) int {
	if limit <= 0 {
		return defaultAuditLimit
	}
	if limit > maxAuditLimit {
		return maxAuditLimit
	}
	return limit
}

type Store interface {
	// —— 网络 ——
	// CreateNetwork 创建组网：OwnerUserID 必填且用户须存在；ID 全局唯一，
	// 重复返回 ErrExists。DefaultConfig 为零值时种子化为 SystemDefaultConfig；
	// UID 由存储分配。
	CreateNetwork(ctx context.Context, n Network) error
	GetNetworkByUID(ctx context.Context, uid uint64) (Network, error)
	// GetNetworkByID 按全局唯一 slug 定位网络。
	GetNetworkByID(ctx context.Context, id string) (Network, error)
	// ListNetworksForUser 返回该用户拥有或被添加为只读成员的网络（UID 升序）。
	// 系统管理员的全量视图由 ListNetworks 提供。
	ListNetworksForUser(ctx context.Context, userID uint64) ([]Network, error)
	// ListNetworks 返回全部网络（启动校验/管理 API 用）。
	ListNetworks(ctx context.Context) ([]Network, error)
	// DeleteNetwork 按 UID 删除组网；级联删除 nodes/proxy_acl/known_peers/
	// node_config/tokens/network_members 并递增 revision。
	DeleteNetwork(ctx context.Context, uid uint64) error
	// UpdateNetworkConfig 替换网络默认业务配置并递增 config_revision，返回新 revision。
	UpdateNetworkConfig(ctx context.Context, networkUID uint64, cfg NodeConfig) (uint64, error)

	// —— 网络只读成员 ——

	// ListNetworkMembers 返回网络成员（按 user_id 升序，含用户名）。
	ListNetworkMembers(ctx context.Context, networkUID uint64) ([]NetworkMember, error)
	GetNetworkMember(ctx context.Context, networkUID, userID uint64) (NetworkMember, error)
	// AddNetworkMember 把已存在且启用的用户添加为只读成员；addedBy=0 表示
	// system。用户不存在 → ErrNotFound；已禁用 → ErrUserDisabled；已是成员 →
	// ErrExists；网络不存在 → ErrNotFound。
	AddNetworkMember(ctx context.Context, networkUID, userID, addedBy uint64) error
	// RemoveNetworkMember 移除成员；不存在 → ErrNotFound。
	RemoveNetworkMember(ctx context.Context, networkUID, userID uint64) error

	// GetNodeConfig 读取节点覆盖与其 revision；无覆盖返回 ErrNotFound。
	GetNodeConfig(ctx context.Context, peerID string) (NodeConfigOverride, uint64, error)
	// PutNodeConfig 写入/替换节点覆盖并递增该节点 config_revision，返回新 revision。
	PutNodeConfig(ctx context.Context, peerID string, networkUID uint64, override NodeConfigOverride) (uint64, error)
	// DeleteNodeConfig 删除节点覆盖（吊销时随删）；不存在返回 ErrNotFound。
	DeleteNodeConfig(ctx context.Context, peerID string) error

	// GetRelayConfig 返回中心中继业务配置（未设置时回退系统默认）。
	GetRelayConfig(ctx context.Context) (RelayConfig, error)
	// UpdateRelayConfig 写入管理员配置。
	UpdateRelayConfig(ctx context.Context, cfg RelayConfig) error

	// PutNode 写入/替换节点记录并递增 revision，返回新 revision。
	PutNode(ctx context.Context, n Node) (uint64, error)
	// TouchNode 更新 LastSeen 与节点上报的应用状态（续约），不递增 revision。
	TouchNode(ctx context.Context, peerID string, lastSeen time.Time, appliedConfigRev uint64, restartPending bool) error
	// ExpireNodes 摘除 LastSeen 早于 before 的节点，返回被摘除的 PeerID（升序）；有删除时递增 revision。
	ExpireNodes(ctx context.Context, before time.Time) ([]string, error)
	GetNode(ctx context.Context, peerID string) (Node, error)
	ListNodes(ctx context.Context) ([]Node, error)
	// DeleteNode 删除节点记录并递增 revision；不存在返回 ErrNotFound。
	DeleteNode(ctx context.Context, peerID string) error
	Revision(ctx context.Context) (uint64, error)

	// SaveOverlayState 覆盖保存 overlay 控制器快照（网关映射/VIP/绑定/revision）。
	SaveOverlayState(ctx context.Context, revision uint64, state []byte) error
	// LoadOverlayState 读取快照；不存在返回 ErrNotFound。
	LoadOverlayState(ctx context.Context) (uint64, []byte, error)

	// PutRelay 写入/替换中继登记（重复登记即续期；中继不参与 revision）。
	PutRelay(ctx context.Context, r Relay) error
	// ExpireRelays 摘除 LastSeen 早于 before 的中继，返回 PeerID（升序）。
	ExpireRelays(ctx context.Context, before time.Time) ([]string, error)
	ListRelays(ctx context.Context) ([]Relay, error)

	// —— 准入（enroll token 与 known_peers）——

	// CreateToken 写入令牌记录；tokenHash 为明文令牌的 sha256。
	CreateToken(ctx context.Context, t Token, tokenHash []byte) error
	// ListTokens 返回全部令牌（不含 hash 与明文）。
	ListTokens(ctx context.Context) ([]Token, error)
	// GetTokenByHash 按 hash 读取令牌但不消费；未知/已吊销 → ErrNotFound。
	GetTokenByHash(ctx context.Context, tokenHash []byte) (Token, error)
	// ConsumeToken 按 hash 原子扣减一次使用并追加使用 PeerID。
	// 未知/已吊销 → ErrNotFound；过期 → ErrTokenExpired；耗尽 → ErrTokenExhausted。
	ConsumeToken(ctx context.Context, tokenHash []byte, peerID string, now time.Time) (Token, error)
	// DeleteToken 吊销令牌（物理删除）；不存在 → ErrNotFound。
	DeleteToken(ctx context.Context, id string) error

	// PutKnownPeer 记录/更新"曾入网"绑定（幂等；保留首次入网时间）。
	PutKnownPeer(ctx context.Context, k KnownPeer) error
	GetKnownPeer(ctx context.Context, peerID string) (KnownPeer, error)
	// DeleteKnownPeer 吊销绑定（再入网须新 token）；不存在 → ErrNotFound。
	DeleteKnownPeer(ctx context.Context, peerID string) error
	ListKnownPeers(ctx context.Context) ([]KnownPeer, error)

	// —— 目标型代理 ACL ——

	// PutProxyACL 新增（ID=0，分配 ID）或替换（ID>0）规则，递增 revision，
	// 返回持久化后的规则与新 revision。
	PutProxyACL(ctx context.Context, rule proxyacl.Rule) (proxyacl.Rule, uint64, error)
	// DeleteProxyACL 删除规则并递增 revision；不存在返回 ErrNotFound。
	DeleteProxyACL(ctx context.Context, id uint64) (uint64, error)
	// ListProxyACL 返回全部网络的目标型规则（调用方按 network_uid 过滤）。
	ListProxyACL(ctx context.Context) ([]proxyacl.Rule, error)

	// —— PC 客户端设备 ——

	// CreateClientDevice 创建或更新（同一 peer_id 且属于同一用户）设备绑定。
	// peer_id 已被其他用户占用 → ErrExists；设备已吊销 → ErrDeviceRevoked。
	CreateClientDevice(ctx context.Context, d ClientDevice) (ClientDevice, error)
	GetClientDeviceByPeer(ctx context.Context, peerID string) (ClientDevice, error)
	ListClientDevices(ctx context.Context) ([]ClientDevice, error)
	// RevokeClientDevice 吊销设备并返回新的撤销 epoch；不存在/已吊销 → ErrNotFound。
	RevokeClientDevice(ctx context.Context, id uint64) (uint64, error)
	TouchClientDevice(ctx context.Context, id uint64, at time.Time) error
	// ListRevokedDeviceIDs 返回全部已吊销设备 ID（升序）。
	ListRevokedDeviceIDs(ctx context.Context) ([]uint64, error)
	// RevocationEpoch 返回设备撤销 epoch（每次吊销递增）。
	RevocationEpoch(ctx context.Context) (uint64, error)

	// —— 用户（全局身份）——

	// CreateUser 创建用户并分配 ID；用户名重复返回 ErrExists。Role 为空时
	// 默认为 user，非法角色返回 ErrInvalidArgument。
	CreateUser(ctx context.Context, u User) (uint64, error)
	GetUserByID(ctx context.Context, id uint64) (User, error)
	// GetUserByUsername 按用户名（精确）登录查找。
	GetUserByUsername(ctx context.Context, username string) (User, error)
	SetUserPasswordHash(ctx context.Context, id uint64, hash string) error
	// SetUserDisabled 启用/禁用用户。禁用启用的 admin 时若其为最后一个
	// 启用的 admin → ErrLastAdmin（计数与写入原子）。
	SetUserDisabled(ctx context.Context, id uint64, disabled bool) error
	SetUserMustChangePassword(ctx context.Context, id uint64, must bool) error
	// SetUserRole 修改全局角色（admin|user）。把启用的 admin 降为 user 时
	// 若其为最后一个启用的 admin → ErrLastAdmin（计数与写入原子）。
	SetUserRole(ctx context.Context, id uint64, role string) error
	// CountEnabledAdmins 返回 role=admin 且未禁用的用户数。
	CountEnabledAdmins(ctx context.Context) (int, error)
	ListUsers(ctx context.Context) ([]User, error)
	TouchUserLogin(ctx context.Context, id uint64, at time.Time) error

	// AppendAudit 在全局链上事务性追加一条审计记录：
	// 锁链头 → chain_seq+1 → hash=sha256(prev||canonical(event)) → 插入 →
	// 更新链头（提交）。失败不应阻断业务，由调用方记录。
	AppendAudit(ctx context.Context, ev AuditEvent) error
	// AppendAuditOutbox 持久化"待追链"事件（关键操作）：payload 存 JSON，
	// 分发器（ProcessAuditOutbox）串行链化后标记 processed。幂等由 processed_at
	// 与链化同事务保证。
	AppendAuditOutbox(ctx context.Context, ev AuditEvent) error
	// ProcessAuditOutbox 取至多 limit 条待处理事件，逐行事务内链化并标记
	// processed；失败该行 attempts+1、记录 last_error 并保持 pending。
	// attempts 达到 auditOutboxMaxAttempts 的行不再被选中（避免毒行饿死后续
	// 事件）。返回本轮成功处理条数；遇错时返回已处理数与首个错误。
	ProcessAuditOutbox(ctx context.Context, limit int) (int, error)
	// VerifyAudit 重算全局链：缺失 chain_seq、prev_hash 不匹配、hash 不匹配、
	// 链头与末行不一致均返回断点。
	VerifyAudit(ctx context.Context) ([]AuditBreak, error)
	// VerifyAll 是 VerifyAudit 的别名（单链部署不再区分 scope）。
	VerifyAll(ctx context.Context) ([]AuditBreak, error)
	// ListAuditRange 按范围返回审计，按 id 升序；AfterID 为流式导出游标。
	// limit 缺省 500、上限 1000。
	ListAuditRange(ctx context.Context, f AuditRangeFilter) ([]AuditEvent, error)
	// CountAuditRange 统计范围内审计行数，最多扫描 limit+1 行：返回值 > limit
	// 表示存在额外行（用于导出在开始流式输出前判断是否截断）。limit<=0 时
	// 使用 defaultAuditRangeLimit。
	CountAuditRange(ctx context.Context, f AuditRangeFilter, limit int) (int, error)
	// ListAudit 返回全局审计（actor/action 过滤），按 id 降序；limit 默认
	// 100、上限 500；beforeID>0 时仅返回 id<beforeID 的记录。
	ListAudit(ctx context.Context, f AuditFilter) ([]AuditEvent, error)

	Close() error
}
