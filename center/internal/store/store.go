package store

import (
	"context"
	"errors"
	"time"
)

// Network 是组网：单租户部署下的资源隔离单元，网关单归属，网络之间不可
// 发现/不可路由。UID 是内部唯一标识（所有内部引用一律用 UID）；ID（slug）
// 全局唯一，用于 URL/API 寻址。OwnerUserID 是创建者（网络 owner）。
type Network struct {
	UID         uint64    `json:"-"` // 内部标识，不出现在 API 响应
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	OwnerUserID uint64    `json:"owner_user_id"`
	CreatedAt   time.Time `json:"created_at"`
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

type Node struct {
	PeerID     string    `json:"peer_id"`
	NetworkUID uint64    `json:"network_uid"`
	Addrs      []string  `json:"addrs"`
	RelayAddrs []string  `json:"relay_addrs"`
	Version    string    `json:"version"`
	LastSeen   time.Time `json:"last_seen"`
}

// Relay 是中继节点的登记记录。DisplayName 是中心托管名称；空值表示未命名。
type Relay struct {
	PeerID          string    `json:"peer_id"`
	Addrs           []string  `json:"addrs"`
	Region          string    `json:"region"`
	DisplayName     string    `json:"display_name,omitempty"`
	MaxReservations uint32    `json:"max_reservations"`
	LastSeen        time.Time `json:"last_seen"`
}

// GatewayInvite 是网关首次入网的一次性邀请。明文仅创建时返回一次，服务端
// 只存 sha256；兑换成功即删除，不保留 used_by/历史。
type GatewayInvite struct {
	ID          string
	NetworkUID  uint64
	CreatedBy   uint64
	DisplayName string
	ExpiresAt   time.Time
	CreatedAt   time.Time
}

// GatewayInviteRedemption 是一次邀请兑换结果。AlreadyEnrolled 表示该 PeerID
// 已绑定同一网络，邀请未被消费。
type GatewayInviteRedemption struct {
	Invite          GatewayInvite
	AlreadyEnrolled bool
}

const (
	// GatewayInviteTTL 是网关邀请的固定有效期。
	GatewayInviteTTL = 30 * time.Minute
	// MaxPendingGatewayInvitesPerNetwork 是单网络待接入邀请上限。
	MaxPendingGatewayInvitesPerNetwork = 20
)

// KnownPeer 是"曾入网"凭据：首次入网时由中心绑定身份与归属；
// 删除即吊销（再入网须新邀请）。不随租约过期。
type KnownPeer struct {
	PeerID          string    `json:"peer_id"`
	NetworkUID      uint64    `json:"network_uid"`
	DisplayName     string    `json:"display_name,omitempty"`
	FirstEnrolledAt time.Time `json:"first_enrolled_at"`
}

// ClientDevice 是 PC 客户端设备（账号密码首次绑定后，以设备密钥续签）。
// status=revoked 后中心拒绝该设备的 overlay 认证；撤销 epoch 随认证快照下发。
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

// ErrGatewayInviteExpired 表示邀请已过期；ErrGatewayInviteLimit 表示当前网络
// 待接入邀请已达上限；ErrPeerEnrolledElsewhere 表示 PeerID 已绑定其他网络，
// 不允许静默改绑。
var (
	ErrGatewayInviteExpired  = errors.New("store: gateway invite expired")
	ErrGatewayInviteLimit    = errors.New("store: gateway invite limit reached")
	ErrPeerEnrolledElsewhere = errors.New("store: peer already enrolled in another network")
)

// ErrInvalidArgument 表示必填字段缺失或取值非法。
var ErrInvalidArgument = errors.New("store: invalid argument")

// ErrNameConflict 表示中心托管的可读名称在作用域内已被占用。
var ErrNameConflict = errors.New("store: display name already in use")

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
	// 重复返回 ErrExists；UID 由存储分配。
	CreateNetwork(ctx context.Context, n Network) error
	GetNetworkByUID(ctx context.Context, uid uint64) (Network, error)
	// GetNetworkByID 按全局唯一 slug 定位网络。
	GetNetworkByID(ctx context.Context, id string) (Network, error)
	// ListNetworksForUser 返回该用户拥有或被添加为只读成员的网络（UID 升序）。
	// 系统管理员的全量视图由 ListNetworks 提供。
	ListNetworksForUser(ctx context.Context, userID uint64) ([]Network, error)
	// ListNetworks 返回全部网络（启动校验/管理 API 用）。
	ListNetworks(ctx context.Context) ([]Network, error)
	// DeleteNetwork 按 UID 删除组网并级联清理关联记录，递增 revision。
	DeleteNetwork(ctx context.Context, uid uint64) error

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

	// GetRelayConfig 返回中心中继业务配置（未设置时回退系统默认）。
	GetRelayConfig(ctx context.Context) (RelayConfig, error)
	// UpdateRelayConfig 写入管理员配置。
	UpdateRelayConfig(ctx context.Context, cfg RelayConfig) error

	// PutNode 写入/替换节点记录并递增 revision，返回新 revision。
	PutNode(ctx context.Context, n Node) (uint64, error)
	// TouchNodeSeen updates only LastSeen for an already-enrolled node. The
	// overlay protocol uses it as a liveness keepalive.
	TouchNodeSeen(ctx context.Context, peerID string, lastSeen time.Time) error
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
	// 已存在的中心托管名称不会被注册上报覆盖。
	PutRelay(ctx context.Context, r Relay) error
	// SetRelayDisplayName 设置/清除中继可读名称；全局唯一（忽略大小写）。
	// 中继不存在 → ErrNotFound；名称冲突 → ErrNameConflict。
	SetRelayDisplayName(ctx context.Context, peerID, name string) error
	// ExpireRelays 摘除 LastSeen 早于 before 的中继，返回 PeerID（升序）。
	ExpireRelays(ctx context.Context, before time.Time) ([]string, error)
	ListRelays(ctx context.Context) ([]Relay, error)

	// —— 准入（网关邀请与 known_peers）——

	// CreateGatewayInvite 写入一次性邀请；secretHash 为明文邀请的 sha256。
	// 同一网络待接入（未过期）邀请达到上限 → ErrGatewayInviteLimit。
	CreateGatewayInvite(ctx context.Context, inv GatewayInvite, secretHash []byte) error
	// ListGatewayInvites 返回指定网络未过期邀请（按 created_at、id 升序），
	// 不含 hash/明文。
	ListGatewayInvites(ctx context.Context, networkUID uint64, now time.Time) ([]GatewayInvite, error)
	// DeleteGatewayInvite 删除该网络下的邀请；不存在/跨网络 → ErrNotFound。
	DeleteGatewayInvite(ctx context.Context, networkUID uint64, id string) error
	// RedeemGatewayInvite 原子校验邀请、绑定 known_peers 并删除邀请。
	// 未知/已兑换 → ErrNotFound；过期 → ErrGatewayInviteExpired；
	// PeerID 已绑定其他网络 → ErrPeerEnrolledElsewhere（邀请保留）。
	// 已绑定同一网络 → AlreadyEnrolled=true（邀请保留）。
	RedeemGatewayInvite(ctx context.Context, secretHash []byte, peerID string, now time.Time) (GatewayInviteRedemption, error)
	// ExpireGatewayInvites 删除 expires_at <= now 的邀请，返回删除行数。
	ExpireGatewayInvites(ctx context.Context, now time.Time) (int64, error)

	// PutKnownPeer 记录"曾入网"绑定（幂等；保留首次入网时间）。
	// PeerID 已绑定其他网络 → ErrPeerEnrolledElsewhere，不修改原绑定。
	PutKnownPeer(ctx context.Context, k KnownPeer) error
	GetKnownPeer(ctx context.Context, peerID string) (KnownPeer, error)
	// SetGatewayDisplayName 设置/清除网关可读名称；同一网络内唯一（忽略大小写）。
	// 网关不存在 → ErrNotFound；名称冲突 → ErrNameConflict。
	SetGatewayDisplayName(ctx context.Context, networkUID uint64, peerID, name string) error
	// DeleteKnownPeer 吊销绑定（再入网须新邀请）；不存在 → ErrNotFound。
	DeleteKnownPeer(ctx context.Context, peerID string) error
	ListKnownPeers(ctx context.Context) ([]KnownPeer, error)

	// —— PC 客户端设备 ——

	// CreateClientDevice creates or refreshes the (user_id, peer_id) row.
	// The same peer id may be enrolled by different users, but a revoked row
	// cannot be revived (ErrDeviceRevoked).
	CreateClientDevice(ctx context.Context, d ClientDevice) (ClientDevice, error)
	GetClientDeviceByUserPeer(ctx context.Context, userID uint64, peerID string) (ClientDevice, error)
	ListClientDevices(ctx context.Context) ([]ClientDevice, error)
	ListClientDevicesByUser(ctx context.Context, userID uint64) ([]ClientDevice, error)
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
