package store

import (
	"context"
	"errors"
	"net"
	"strings"
	"time"

	"github.com/lanmusec/teleporter/internal/acl"
)

// Vnet 是一个真实网段到虚拟段的分配结果。
type Vnet struct {
	RealSubnet string `json:"real_subnet"`
	Cidr       string `json:"vnet_cidr"`
	GatewayVIP string `json:"gateway_vip"`
}

// Network 是组网（团队内的资源隔离单元）；网关单归属，跨网不可发现/不可路由。
// UID 是内部唯一标识（所有内部引用一律用 UID）；ID（slug）仅在团队内唯一，
// 只用于 URL/API 展示与团队内寻址。DefaultConfig 是网络默认业务配置（建网时
// 种子化为系统默认），对网内所有未被节点覆盖的项生效；ConfigRevision 随默认
// 配置变更递增。
type Network struct {
	UID            uint64     `json:"-"` // 内部标识，不出现在 API 响应
	ID             string     `json:"id"`
	TeamID         uint64     `json:"-"` // 取自 active_team，API 不暴露
	Name           string     `json:"name"`
	CreatedAt      time.Time  `json:"created_at"`
	DefaultConfig  NodeConfig `json:"default_config"`
	ConfigRevision uint64     `json:"config_revision"`
	// VnetPlacement 是网络的独立虚拟地址块（规范 CIDR）；空 = legacy 网络
	// （沿用网络内复用 vnet_space 语义，不可 peering）。
	VnetPlacement string `json:"vnet_placement"`
	// PlacementLocked 表示网络已开始节点注册，placement 不再允许修改。
	// 仅内部使用（不通过 API 暴露）。
	PlacementLocked bool `json:"-"`
}

// VnetPlacement 是 placement 的只读视图（分配建议/已用列表用）。
type VnetPlacement struct {
	NetworkUID  uint64 `json:"network_uid"`
	NetworkID   string `json:"network_id"`
	NetworkName string `json:"network_name"`
	TeamID      uint64 `json:"-"`
	CIDR        string `json:"cidr"`
}

// PeeringStatus 是 peering 状态机取值。
type PeeringStatus string

const (
	PeeringPending  PeeringStatus = "pending"
	PeeringActive   PeeringStatus = "active"
	PeeringRejected PeeringStatus = "rejected"
	PeeringRevoked  PeeringStatus = "revoked"
)

func (s PeeringStatus) Valid() bool {
	switch s {
	case PeeringPending, PeeringActive, PeeringRejected, PeeringRevoked:
		return true
	}
	return false
}

// Peering 是两网络间的 peering 记录。NetworkAUID < NetworkBUID（规范化），
// 与发起方无关；RequestedNetworkUID 记录发起方网络（请求方向，0 = 迁移前
// 未记录），RequestedBy/ApprovedBy 为用户 ID。
type Peering struct {
	ID                  uint64        `json:"id"`
	NetworkAUID         uint64        `json:"network_a_uid"`
	NetworkBUID         uint64        `json:"network_b_uid"`
	RequestedNetworkUID uint64        `json:"requested_network_uid,omitempty"`
	Status              PeeringStatus `json:"status"`
	RequestedBy         uint64        `json:"requested_by,omitempty"`
	ApprovedBy          uint64        `json:"approved_by,omitempty"`
	CreatedAt           time.Time     `json:"created_at"`
	UpdatedAt           time.Time     `json:"updated_at"`
}

// TargetNetworkUID 返回非发起方（目标）网络 UID。RequestedNetworkUID 为 0 时
// 无法判断方向，返回 0（跨团队语义下视为不可审批）。
func (p Peering) TargetNetworkUID() uint64 {
	switch p.RequestedNetworkUID {
	case 0:
		return 0
	case p.NetworkAUID:
		return p.NetworkBUID
	case p.NetworkBUID:
		return p.NetworkAUID
	default:
		return 0
	}
}

// NodeConfig 是中心下发的完整业务配置（网络默认配置与节点生效配置共用此形状）。
// 字段与注册协议 NodeConfig 对齐；中继字段对网关无意义（反之亦然）。
type NodeConfig struct {
	ReachableSubnets   []string `json:"reachable_subnets"`
	RenewIntervalSec   uint32   `json:"renew_interval_sec"`
	TunMTU             uint32   `json:"tun_mtu"`
	MSSClamp           bool     `json:"mss_clamp"`
	DatapathEnabled    bool     `json:"datapath_enabled"`
	Region             string   `json:"region"`
	MaxReservations    uint32   `json:"max_reservations"`
	CircuitDurationSec uint32   `json:"circuit_duration_sec"`
	CircuitDataBytes   uint64   `json:"circuit_data_bytes"`
}

// SystemDefaultConfig 是系统默认业务配置（建网种子与中继种子同源）。
func SystemDefaultConfig() NodeConfig {
	return NodeConfig{
		RenewIntervalSec:   20,
		TunMTU:             1350,
		MSSClamp:           true,
		DatapathEnabled:    true,
		MaxReservations:    4096,
		CircuitDurationSec: 120,
		CircuitDataBytes:   128 << 20,
	}
}

// NodeConfigOverride 是节点级覆盖：nil 指针 = 未覆盖（沿用网络默认/节点记录），
// 支持"只改某一项"。ReachableSubnets 非空时同样覆盖（预置/纠偏场景）。
type NodeConfigOverride struct {
	ReachableSubnets   []string `json:"reachable_subnets,omitempty"`
	RenewIntervalSec   *uint32  `json:"renew_interval_sec,omitempty"`
	TunMTU             *uint32  `json:"tun_mtu,omitempty"`
	MSSClamp           *bool    `json:"mss_clamp,omitempty"`
	DatapathEnabled    *bool    `json:"datapath_enabled,omitempty"`
	Region             *string  `json:"region,omitempty"`
	MaxReservations    *uint32  `json:"max_reservations,omitempty"`
	CircuitDurationSec *uint32  `json:"circuit_duration_sec,omitempty"`
	CircuitDataBytes   *uint64  `json:"circuit_data_bytes,omitempty"`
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
		CircuitDurationSec: 120,
		CircuitDataBytes:   128 << 20,
	}
}

// MergeNodeConfig 合成节点生效配置：网络默认配置 ⊕ 节点覆盖（nil = 未覆盖）。
// 网段三级来源：节点覆盖 > 节点记录（recordSubnets）> 空。
func MergeNodeConfig(base NodeConfig, ov NodeConfigOverride, recordSubnets []string) NodeConfig {
	out := base
	if ov.RenewIntervalSec != nil {
		out.RenewIntervalSec = *ov.RenewIntervalSec
	}
	if ov.TunMTU != nil {
		out.TunMTU = *ov.TunMTU
	}
	if ov.MSSClamp != nil {
		out.MSSClamp = *ov.MSSClamp
	}
	if ov.DatapathEnabled != nil {
		out.DatapathEnabled = *ov.DatapathEnabled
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
	subnets := recordSubnets
	if len(ov.ReachableSubnets) > 0 {
		subnets = ov.ReachableSubnets
	}
	if subnets == nil {
		subnets = []string{}
	}
	out.ReachableSubnets = append([]string(nil), subnets...)
	return out
}

type Node struct {
	PeerID           string    `json:"peer_id"`
	NetworkUID       uint64    `json:"network_uid"`
	Addrs            []string  `json:"addrs"`
	RelayAddrs       []string  `json:"relay_addrs"`
	ReachableSubnets []string  `json:"reachable_subnets"`
	Vnets            []Vnet    `json:"vnets"`
	Version          string    `json:"version"`
	LastSeen         time.Time `json:"last_seen"`
	// AppliedConfigRevision 是节点最新上报的已应用配置版本（0 = 未报告）；
	// RestartPending 表示节点存在须重启才能生效的配置变更（控制台标记）。
	AppliedConfigRevision uint64 `json:"applied_config_revision"`
	RestartPending        bool   `json:"restart_pending"`
}

// Route 以虚拟段为路由目标（UNIQUE(network_uid, vnet_cidr)；不同网络可以
// 复用相同虚拟段与真实网段）。
type Route struct {
	VnetCIDR   string `json:"vnet_cidr"`
	Subnet     string `json:"real_subnet"`
	PeerID     string `json:"peer_id"`
	NetworkUID uint64 `json:"network_uid"`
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

// —— 用户 ——

type User struct {
	ID                 uint64    `json:"id"`
	Username           string    `json:"username"`
	Email              string    `json:"email"`
	DisplayName        string    `json:"display_name"`
	PasswordHash       string    `json:"-"`
	EmailVerified      bool      `json:"email_verified"`
	MustChangePassword bool      `json:"must_change_password"`
	TOTPEnabled        bool      `json:"totp_enabled"`
	TOTPSecret         string    `json:"-"`
	Disabled           bool      `json:"disabled"`
	CreatedAt          time.Time `json:"created_at"`
	UpdatedAt          time.Time `json:"updated_at"`
	LastLoginAt        time.Time `json:"last_login_at"`
}

type UserTokenKind string

const (
	UserTokenVerifyEmail   UserTokenKind = "verify_email"
	UserTokenResetPassword UserTokenKind = "reset_password"
)

func (k UserTokenKind) valid() bool {
	return k == UserTokenVerifyEmail || k == UserTokenResetPassword
}

// UserToken 是邮箱验证/密码重置令牌（哈希存储、TTL、单次）。
type UserToken struct {
	ID        uint64        `json:"id"`
	UserID    uint64        `json:"user_id"`
	Kind      UserTokenKind `json:"kind"`
	ExpiresAt time.Time     `json:"expires_at"`
	UsedAt    *time.Time    `json:"used_at,omitempty"`
	CreatedAt time.Time     `json:"created_at"`
}

// —— 团队（租户）——

type TeamKind string

const (
	TeamPersonal TeamKind = "personal"
	TeamOrg      TeamKind = "org"
)

type TeamRole string

const (
	RoleOwner    TeamRole = "owner"
	RoleAdmin    TeamRole = "admin"
	RoleOperator TeamRole = "operator"
	RoleViewer   TeamRole = "viewer"
)

func (r TeamRole) valid() bool {
	switch r {
	case RoleOwner, RoleAdmin, RoleOperator, RoleViewer:
		return true
	}
	return false
}

// memberRoleValid 用于邀请/成员设置：owner 只能通过 transfer-owner 产生。
func memberRoleValid(r TeamRole) bool {
	return r == RoleAdmin || r == RoleOperator || r == RoleViewer
}

// Team 团队（租户）。SuspendedAt 非 nil 表示团队已被平台停用（控制面语义：
// 撤销会话/API Token/邀请，协议 Register/Sync 拒绝；不承诺数据面立即断流）。
type Team struct {
	ID              uint64     `json:"id"`
	Slug            string     `json:"slug"`
	Name            string     `json:"name"`
	Kind            TeamKind   `json:"kind"`
	CreatedBy       uint64     `json:"created_by,omitempty"`
	CreatedAt       time.Time  `json:"created_at"`
	SuspendedAt     *time.Time `json:"suspended_at,omitempty"`
	SuspendedReason string     `json:"suspended_reason,omitempty"`
	SuspendedBy     uint64     `json:"suspended_by,omitempty"`
}

// Suspended 报告团队是否已停用。
func (t Team) Suspended() bool { return t.SuspendedAt != nil }

// PlatformAdmin 是平台管理员授权记录（平台权限与团队角色完全分离）。
type PlatformAdmin struct {
	UserID    uint64    `json:"user_id"`
	GrantedBy uint64    `json:"granted_by,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

type TeamMember struct {
	TeamID   uint64    `json:"team_id"`
	UserID   uint64    `json:"user_id"`
	Role     TeamRole  `json:"role"`
	JoinedAt time.Time `json:"joined_at"`
}

// TeamInvite 是邀请链接记录（T2 接入 store 方法；表已在 0010 建立）。
type TeamInvite struct {
	ID        uint64    `json:"id"`
	TeamID    uint64    `json:"team_id"`
	Role      TeamRole  `json:"role"` // 仅 admin/operator/viewer
	UsesLeft  int       `json:"uses_left"`
	ExpiresAt time.Time `json:"expires_at"`
	CreatedBy uint64    `json:"created_by,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

// UserIdentity 是外部 OIDC 身份到本地用户的绑定：同一 (issuer, subject) 全局
// 唯一，且同一用户在同一 issuer 下至多一个 subject（T3）。Email 为该 IdP 声明
// 的邮箱快照（小写），仅用于审计/展示，不参与自动关联。
type UserIdentity struct {
	Issuer    string    `json:"issuer"`
	Subject   string    `json:"subject"`
	UserID    uint64    `json:"user_id"`
	Email     string    `json:"email,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

// APIToken 是机器凭据（user + team；角色每次请求实时解析）。
// T2 接入 store 方法；表已在 0010 建立。
type APIToken struct {
	ID         uint64     `json:"id"`
	UserID     uint64     `json:"user_id"`
	TeamID     uint64     `json:"team_id"`
	Name       string     `json:"name"`
	ExpiresAt  *time.Time `json:"expires_at,omitempty"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
}

// AuditEvent 是一条 append-only 审计记录（T1 由恢复 CLI 写入；HTTP 审计为 T2）。
// TeamID=0 表示账户级事件。Scope 取值 team/account/platform；写入时为空则按
// TeamID 推导（非 0=team，0=account），平台事件显式写 platform。
// ID 由存储分配（单调递增），用于团队/平台审计分页。
type AuditEvent struct {
	ID          uint64         `json:"id"`
	At          time.Time      `json:"at"`
	Scope       string         `json:"scope,omitempty"`
	TeamID      uint64         `json:"team_id,omitempty"`
	ActorUserID uint64         `json:"actor_user_id,omitempty"`
	Actor       string         `json:"actor"`
	Roles       []string       `json:"roles"`
	Method      string         `json:"method"`
	Action      string         `json:"action"`
	Target      string         `json:"target"`
	Detail      map[string]any `json:"detail,omitempty"`
	IP          string         `json:"ip"`

	// T4-D 链字段。Legacy 行 hash_version=0 且其余为空；链化行 hash_version=1。
	ChainSeq    int64  `json:"chain_seq,omitempty"`
	HashVersion int    `json:"hash_version"`
	PrevHash    []byte `json:"prev_hash,omitempty"`
	Hash        []byte `json:"hash,omitempty"`
}

// AuditBreak 是哈希链校验发现的一处断点/不一致（RowID=0 表示链尾/链头缺失）。
type AuditBreak struct {
	Scope   string `json:"scope"`
	ScopeID uint64 `json:"scope_id"`
	RowID   uint64 `json:"row_id,omitempty"`
	Seq     int64  `json:"seq"`
	Kind    string `json:"kind"`
	Detail  string `json:"detail,omitempty"`
}

// AuditBreak 的 Kind 取值。
const (
	AuditBreakMissingSeq  = "missing_seq"
	AuditBreakPrevHash    = "prev_hash_mismatch"
	AuditBreakHash        = "hash_mismatch"
	AuditBreakHead        = "head_mismatch"
	AuditBreakHashVersion = "unsupported_hash_version"
)

// AuditRangeFilter 是导出用范围查询条件：Scope 空=全部；TeamID>0 限定团队；
// From/To 为零值表示不限；AfterID 用于按 id 升序流式分页。
type AuditRangeFilter struct {
	Scope   string
	TeamID  uint64
	From    time.Time
	To      time.Time
	AfterID uint64
	Limit   int
}

// AuditFilter 是跨团队/平台审计查询条件（零值字段不参与过滤）。
type AuditFilter struct {
	Scope    string // team|account|platform；空 = 全部
	TeamID   uint64
	Actor    string
	Action   string
	Limit    int
	BeforeID uint64
}

// DeriveAuditScope 按 TeamID 推导缺省审计 scope（平台事件必须显式写 platform）。
func DeriveAuditScope(teamID uint64) string {
	if teamID != 0 {
		return "team"
	}
	return "account"
}

var ErrNotFound = errors.New("store: not found")

// ErrExists 表示目标（如组网 ID、用户名、团队 slug）已存在。
var ErrExists = errors.New("store: already exists")

// ErrTokenExpired / ErrTokenExhausted 是令牌校验失败的分类结果。
var (
	ErrTokenExpired   = errors.New("store: token expired")
	ErrTokenExhausted = errors.New("store: token exhausted")
)

// ErrInvalidArgument 表示必填字段缺失或取值非法（如网络 team_id 为空）。
var ErrInvalidArgument = errors.New("store: invalid argument")

// ErrOwnerImmutable 表示试图移除/降级/直接设置团队 owner；
// owner 变更只能通过 TransferTeamOwner（先降后升）。
var ErrOwnerImmutable = errors.New("store: team owner cannot be modified")

// ErrNotEmpty 表示目标仍被引用（如删除仍有网络的团队）。
var ErrNotEmpty = errors.New("store: not empty")

// ErrPlacementRequired 表示网络没有 vnet placement（legacy 网络不可 peering）。
var ErrPlacementRequired = errors.New("store: vnet placement required")

// ErrLocked 表示网络已开始节点注册（placement_locked=true），placement 不可修改。
var ErrLocked = errors.New("store: vnet placement locked")

// ErrVnetConflict 表示 placement 或 peering 的虚拟地址空间冲突。
var ErrVnetConflict = errors.New("store: vnet conflict")

// ErrPeeringNotPending 表示 peering 不处于 pending（接受/拒绝的前提不满足）。
var ErrPeeringNotPending = errors.New("store: peering is not pending")

// ErrUserDisabled 表示目标用户已被禁用（如不能成为团队 owner）。
var ErrUserDisabled = errors.New("store: user is disabled")

// ErrLimit 表示已达到硬上限（团队/成员/网络/enroll token 等）。
// 上限检查与写入在同一事务/锁内完成，调用方直接返回该错误即可。
var ErrLimit = errors.New("store: limit exceeded")

// ErrLastPlatformAdmin 表示撤销会移除最后一个平台管理员（原子校验）。
var ErrLastPlatformAdmin = errors.New("store: last platform admin cannot be removed")

// normalizeEmail 统一小写并去空白；空值表示未设置邮箱。
func normalizeEmail(email string) string {
	return strings.ToLower(strings.TrimSpace(email))
}

// canonicalCIDR 校验并规范化 IPv4 CIDR（vnet placement 存储格式）。
// 非 IPv4 / 非法输入返回 ErrInvalidArgument。
func canonicalCIDR(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", ErrInvalidArgument
	}
	ip, n, err := net.ParseCIDR(raw)
	if err != nil || ip.To4() == nil || n.IP.To4() == nil {
		return "", ErrInvalidArgument
	}
	return n.String(), nil
}

// cidrsOverlap 报告两个规范 IPv4 CIDR 是否相交（解析失败视为相交，fail-closed）。
func cidrsOverlap(a, b string) bool {
	_, na, err := net.ParseCIDR(a)
	if err != nil {
		return true
	}
	_, nb, err := net.ParseCIDR(b)
	if err != nil {
		return true
	}
	return na.Contains(nb.IP) || nb.Contains(na.IP)
}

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
	// CreateNetwork 创建组网（TeamID 必填）；同团队内 ID 已存在返回 ErrExists。
	// DefaultConfig 为零值时种子化为 SystemDefaultConfig；UID 由存储分配。
	CreateNetwork(ctx context.Context, n Network) error
	// CreateNetworkCapped 在团队行锁 + 事务内校验网络数上限后创建（saas）。
	// 超过 max 返回 ErrLimit；重复 slug 返回 ErrExists。
	CreateNetworkCapped(ctx context.Context, n Network, max int) error
	GetNetworkByUID(ctx context.Context, uid uint64) (Network, error)
	// GetNetworkByTeamAndID 按（团队, slug）定位网络；slug 禁止全局解析。
	GetNetworkByTeamAndID(ctx context.Context, teamID uint64, id string) (Network, error)
	ListNetworksByTeam(ctx context.Context, teamID uint64) ([]Network, error)
	// ListNetworks 返回全部团队的网络（启动校验/后台任务用；管理 API 禁止
	// 用它做跨团队可见性判断）。
	ListNetworks(ctx context.Context) ([]Network, error)
	// DeleteNetwork 按 UID 删除组网；级联删除 nodes/tokens/routes/acl/
	// known_peers/node_config 并递增 revision。
	DeleteNetwork(ctx context.Context, uid uint64) error
	// UpdateNetworkConfig 替换网络默认业务配置并递增 config_revision，返回新 revision。
	UpdateNetworkConfig(ctx context.Context, networkUID uint64, cfg NodeConfig) (uint64, error)

	// —— vnet placement / peering（T4-B1）——

	// ListVnetPlacements 返回全部已设置 placement 的网络（按网络 UID 升序）。
	ListVnetPlacements(ctx context.Context) ([]VnetPlacement, error)
	// BeginNetworkRegistration 原子锁定网络的 placement（placement_locked=true）
	// 并返回锁定时的 vnet placement（空 = legacy 网络，注册沿用全局 vnet_space）。
	// 节点注册必须在分配 vnet 前调用，以与 UpdateNetworkPlacement 串行化；
	// 锁定后 placement 直至网络删除都不可再改（幂等）。
	// 网络不存在 → ErrNotFound。
	BeginNetworkRegistration(ctx context.Context, networkUID uint64) (string, error)
	// UpdateNetworkPlacement 为"空网络"（未开始注册、无节点/路由/enroll token）
	// 设置 placement；已锁定（注册已开始）→ ErrLocked；非空 → ErrNotEmpty；
	// 与其它网络 placement 重叠（含完全相同）→ ErrExists；CIDR 非法 →
	// ErrInvalidArgument；网络不存在 → ErrNotFound。
	UpdateNetworkPlacement(ctx context.Context, networkUID uint64, cidr string) error
	// CreatePeering 以 (network_a,network_b) 规范化创建 peering（a<b），并记录
	// 发起方网络 requested_network_uid=networkUID。允许同团队/跨团队；双方均须
	// 有 placement（否则 ErrPlacementRequired）、placement 不相交（防御校验，
	// 否则 ErrVnetConflict）。已存在 pending/active → ErrExists；rejected/revoked
	// 可重新发起（状态回到 pending，并更新发起方网络）。
	CreatePeering(ctx context.Context, networkUID, targetNetworkUID, requestedBy uint64) (Peering, error)
	GetPeering(ctx context.Context, id uint64) (Peering, error)
	ListPeeringsForNetwork(ctx context.Context, networkUID uint64) ([]Peering, error)
	// ListPeeringsForTeam 返回团队任一网络参与的 peering；status 非空时过滤。
	// 方向由 RequestedNetworkUID 与网络团队推导（internal/outgoing/incoming）。
	ListPeeringsForTeam(ctx context.Context, teamID uint64, status PeeringStatus) ([]Peering, error)
	// AcceptPeering 由目标团队 owner（HTTP 层限定）接受 pending peering：
	// 同团队任一侧成员均可（HTTP 层限定 owner）；跨团队仅非发起方网络所属
	// 团队可接受（发起方团队 → ErrNotFound，不泄露）。校验 placement 后置 active。
	AcceptPeering(ctx context.Context, teamID, peeringID, approvedBy uint64) (Peering, error)
	// RejectPeering 将 pending 置 rejected；可见性/团队约束同 AcceptPeering。
	RejectPeering(ctx context.Context, teamID, peeringID uint64) (Peering, error)
	// RevokePeering 将 pending/active/rejected 置 revoked（幂等；团队不匹配 →
	// ErrNotFound）。任一侧 owner 均可撤销（HTTP 层校验网络归属）。
	RevokePeering(ctx context.Context, teamID, peeringID uint64) (Peering, error)
	// ActivePeerNetworkUIDs 返回与网络直接 active peering 的对端网络 UID（非传递）。
	ActivePeerNetworkUIDs(ctx context.Context, networkUID uint64) ([]uint64, error)

	// GetAdminPasswordHash 返回运行时修改的管理员密码 hash（空 = 未设置，回退配置）。
	// 仅供首启 bootstrap 使用；用户上线后该值应被清空（T2 删除列）。
	GetAdminPasswordHash(ctx context.Context) (string, error)
	// SetAdminPasswordHash 持久化管理员密码 hash（覆盖配置文件中的初始值）。
	SetAdminPasswordHash(ctx context.Context, hash string) error

	// GetNodeConfig 读取节点覆盖与其 revision；无覆盖返回 ErrNotFound。
	GetNodeConfig(ctx context.Context, peerID string) (NodeConfigOverride, uint64, error)
	// PutNodeConfig 写入/替换节点覆盖并递增该节点 config_revision，返回新 revision。
	PutNodeConfig(ctx context.Context, peerID string, networkUID uint64, override NodeConfigOverride) (uint64, error)
	// DeleteNodeConfig 删除节点覆盖（吊销时随删）；不存在返回 ErrNotFound。
	DeleteNodeConfig(ctx context.Context, peerID string) error

	// GetRelayConfig 返回中心中继业务配置（未设置时回退系统默认）。
	GetRelayConfig(ctx context.Context) (RelayConfig, error)
	// UpdateRelayConfig 写入平台/私有管理员配置（source=platform）；
	// 此后部署配置种子（EnsureRelayConfig）不得覆盖。
	UpdateRelayConfig(ctx context.Context, cfg RelayConfig) error
	// EnsureRelayConfig 应用部署配置首启种子：仅当配置行缺失或仍为迁移预置
	// 的系统默认（source=default）时写入（source=deployment），返回是否写入。
	// 已有部署种子/平台修改绝不被覆盖。
	EnsureRelayConfig(ctx context.Context, cfg RelayConfig) (bool, error)

	// PutNode 写入/替换节点记录并递增 revision，返回新 revision。
	PutNode(ctx context.Context, n Node) (uint64, error)
	// TouchNode 更新 LastSeen 与节点上报的应用状态（续约），不递增 revision。
	TouchNode(ctx context.Context, peerID string, lastSeen time.Time, appliedConfigRev uint64, restartPending bool) error
	// ExpireNodes 摘除 LastSeen 早于 before 的节点，返回被摘除的 PeerID（升序）；有删除时递增 revision。
	ExpireNodes(ctx context.Context, before time.Time) ([]string, error)
	GetNode(ctx context.Context, peerID string) (Node, error)
	ListNodes(ctx context.Context) ([]Node, error)
	// DeleteNode 删除节点记录（含其路由）并递增 revision；不存在返回 ErrNotFound。
	DeleteNode(ctx context.Context, peerID string) error
	Routes(ctx context.Context) ([]Route, error)
	Revision(ctx context.Context) (uint64, error)

	// PutRelay 写入/替换中继登记（重复登记即续期；中继不参与 revision）。
	PutRelay(ctx context.Context, r Relay) error
	// ExpireRelays 摘除 LastSeen 早于 before 的中继，返回 PeerID（升序）。
	ExpireRelays(ctx context.Context, before time.Time) ([]string, error)
	ListRelays(ctx context.Context) ([]Relay, error)

	// —— 准入（enroll token 与 known_peers）——

	// CreateToken 写入令牌记录；tokenHash 为明文令牌的 sha256。
	CreateToken(ctx context.Context, t Token, tokenHash []byte) error
	// CreateTokenCapped 在团队行锁 + 事务内校验该团队 enroll token 总数上限后写入
	// （saas）。网络必须属于 teamID；超过 max 返回 ErrLimit。
	CreateTokenCapped(ctx context.Context, teamID uint64, t Token, tokenHash []byte, max int) error
	// ListTokens 返回全部令牌（不含 hash 与明文）。
	ListTokens(ctx context.Context) ([]Token, error)
	// GetTokenByHash 按 hash 读取令牌但不消费（用于消费前的团队停用检查）；
	// 未知/已吊销 → ErrNotFound。过期/耗尽分类仍由 ConsumeToken 判定。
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

	// PutACL 新增（ID=0，分配 ID）或替换（ID>0）规则，递增 revision，
	// 返回持久化后的规则与新 revision。
	PutACL(ctx context.Context, rule acl.Rule) (acl.Rule, uint64, error)
	// DeleteACL 删除规则并递增 revision；不存在返回 ErrNotFound。
	DeleteACL(ctx context.Context, id uint64) (uint64, error)
	ListACL(ctx context.Context) ([]acl.Rule, error)

	// —— 平台管理员（平台权限，与团队角色分离；GrantedBy=0 表示 CLI/system）——

	// AddPlatformAdmin 授予平台管理员；用户不存在 → ErrNotFound，已禁用 →
	// ErrUserDisabled，已是平台管理员 → ErrExists。
	AddPlatformAdmin(ctx context.Context, userID, grantedBy uint64) error
	// RemovePlatformAdmin 撤销平台管理员；不存在 → ErrNotFound，撤销会移除最后
	// 一个平台管理员 → ErrLastPlatformAdmin（计数与删除在同一事务/锁内）。
	RemovePlatformAdmin(ctx context.Context, userID uint64) error
	ListPlatformAdmins(ctx context.Context) ([]PlatformAdmin, error)
	IsPlatformAdmin(ctx context.Context, userID uint64) (bool, error)

	// —— 用户（全局个人身份）——

	// CreateUser 创建用户并分配 ID；用户名/邮箱（小写归一）重复返回 ErrExists。
	CreateUser(ctx context.Context, u User) (uint64, error)
	// CreateUserWithTeamOwner 在同一事务内创建用户 + 团队 + owner 成员关系
	// （首启 bootstrap / saas 注册个人空间）。返回 userID, teamID。
	CreateUserWithTeamOwner(ctx context.Context, u User, team Team) (uint64, uint64, error)
	// CreateUserAsTeamOwner 在同一事务内创建用户并把其设为既有团队的 owner
	// （bootstrap 归入迁移生成的默认团队）。团队须尚未有 owner。
	CreateUserAsTeamOwner(ctx context.Context, u User, teamID uint64) (uint64, error)
	// CreateUserWithTeamMember 在同一事务内创建用户并加入既有团队（私有建号）。
	// role 仅 admin/operator/viewer。
	CreateUserWithTeamMember(ctx context.Context, u User, teamID uint64, role TeamRole) (uint64, error)
	GetUserByID(ctx context.Context, id uint64) (User, error)
	// GetUserByUsernameOrEmail 按用户名（精确）或邮箱（小写）登录查找。
	GetUserByUsernameOrEmail(ctx context.Context, login string) (User, error)
	SetUserPasswordHash(ctx context.Context, id uint64, hash string) error
	SetUserEmailVerified(ctx context.Context, id uint64, verified bool) error
	SetUserDisabled(ctx context.Context, id uint64, disabled bool) error
	// DisableUserIfNotOwner 原子禁用用户：若该用户仍是任一团队 owner 则返回
	// ErrOwnerImmutable（与 TransferTeamOwner 通过用户/团队行锁串行化）。
	DisableUserIfNotOwner(ctx context.Context, id uint64) error
	SetUserMustChangePassword(ctx context.Context, id uint64, must bool) error
	SetUserTOTP(ctx context.Context, id uint64, enabled bool, secret string) error
	ListUsers(ctx context.Context) ([]User, error)
	TouchUserLogin(ctx context.Context, id uint64, at time.Time) error

	// —— OIDC 身份绑定（T3）——

	// GetUserIdentity 按 (issuer, subject) 查找身份；不存在 → ErrNotFound。
	GetUserIdentity(ctx context.Context, issuer, subject string) (UserIdentity, error)
	// GetUserIdentityByUser 按 (user, issuer) 查找身份（同一用户在同一 issuer
	// 下至多一个 subject）；不存在 → ErrNotFound。
	GetUserIdentityByUser(ctx context.Context, userID uint64, issuer string) (UserIdentity, error)
	// CreateUserIdentity 绑定外部身份；issuer/subject 为空 → ErrInvalidArgument，
	// 用户不存在 → ErrNotFound，重复（同 subject 或同 user+issuer）→ ErrExists。
	CreateUserIdentity(ctx context.Context, ident UserIdentity) error
	// DeleteUserIdentity 删除绑定（幂等性由调用方保证）；不存在 → ErrNotFound。
	DeleteUserIdentity(ctx context.Context, issuer, subject string) error
	// CreateOIDCUserWithTeamOwner 在同一事务内创建用户 + 个人团队 + owner 成员
	// 关系 + OIDC 身份绑定（saas 自动建号）。任一步失败整体回滚。
	CreateOIDCUserWithTeamOwner(ctx context.Context, u User, team Team, ident UserIdentity) (uint64, uint64, error)
	// CreateOIDCUserWithTeamMember 在同一事务内创建用户 + 加入既有团队 +
	// OIDC 身份绑定（private 自动建号）；role 仅 admin/operator/viewer。
	CreateOIDCUserWithTeamMember(ctx context.Context, u User, teamID uint64, role TeamRole, ident UserIdentity) (uint64, error)

	// —— 用户令牌（邮箱验证/密码重置）——

	// CreateUserToken 在同一事务内先失效该用户同 kind 的旧令牌，再写入新令牌。
	CreateUserToken(ctx context.Context, t UserToken, tokenHash []byte) error
	// ConsumeUserToken 原子单次消费，返回 user id；未知/已用/过期 → ErrNotFound。
	ConsumeUserToken(ctx context.Context, kind UserTokenKind, tokenHash []byte, now time.Time) (uint64, error)
	// DeleteUserTokens 删除该用户某类全部令牌（幂等）。
	DeleteUserTokens(ctx context.Context, userID uint64, kind UserTokenKind) error

	// —— 团队（租户）——

	// CreateTeamWithOwner 原子创建团队与 owner 成员关系，返回团队 ID。
	CreateTeamWithOwner(ctx context.Context, team Team, ownerID uint64) (uint64, error)
	// CreateTeamWithOwnerCapped 在用户行锁 + 事务内校验该用户团队数（含个人团队）
	// 上限后创建（saas）。超过 maxTeamsPerUser 返回 ErrLimit。
	CreateTeamWithOwnerCapped(ctx context.Context, team Team, ownerID uint64, maxTeamsPerUser int) (uint64, error)
	GetTeam(ctx context.Context, id uint64) (Team, error)
	ListTeamsForUser(ctx context.Context, userID uint64) ([]Team, error)
	UpdateTeam(ctx context.Context, id uint64, name string) error
	// DeleteTeam 删除团队（须无网络、无未使用的邀请、除 owner 外无其他成员）；
	// 成员/邀请/API Token 级联删除。检查在团队行锁内完成，避免与并发成员变更竞态。
	DeleteTeam(ctx context.Context, id uint64) error
	// SetTeamSuspended 设置/解除团队停用；suspended=true 时写入 at（零值取当前
	// 时间）、reason、by，false 时清空三列。团队不存在 → ErrNotFound。
	SetTeamSuspended(ctx context.Context, id uint64, suspended bool, reason string, by uint64, at time.Time) error
	// CreateTeamInvite 写入邀请记录（tokenHash 为明文邀请令牌的 sha256）。
	// role 仅 admin/operator/viewer；team 不存在 → ErrNotFound；哈希重复 → ErrExists。
	CreateTeamInvite(ctx context.Context, inv TeamInvite, tokenHash []byte) (uint64, error)
	// CreateTeamInviteCapped 在团队行锁 + 事务内校验待用邀请（uses_left>0）上限后
	// 创建（saas；maxPending<=0 表示不启用上限）。超过 → ErrLimit。
	CreateTeamInviteCapped(ctx context.Context, inv TeamInvite, tokenHash []byte, maxPending int) (uint64, error)
	// ListTeamInvites 返回团队全部邀请（含 created_by/uses_left/expiry；不含哈希）。
	ListTeamInvites(ctx context.Context, teamID uint64) ([]TeamInvite, error)
	// DeleteTeamInvite 吊销团队内的邀请（团队作用域）；不存在 → ErrNotFound。
	DeleteTeamInvite(ctx context.Context, teamID, inviteID uint64) error
	// AcceptTeamInvite 原子接受邀请：定位哈希 → 校验用户/过期 → 已是成员则幂等
	// 返回 (invite, true, nil) 且不扣减 uses →（capped 时）校验用户团队数与团队
	// 成员数 → 写入成员并原子扣减 uses_left。
	// 错误：未知/已吊销 → ErrNotFound；过期 → ErrTokenExpired；已耗尽 →
	// ErrTokenExhausted；超限 → ErrLimit；用户禁用 → ErrUserDisabled。
	AcceptTeamInvite(ctx context.Context, tokenHash []byte, userID uint64, now time.Time,
		maxMembers, maxTeams int, capped bool) (TeamInvite, bool, error)
	// CountTeamInvites 返回团队中仍可用（uses_left > 0）的邀请数。
	CountTeamInvites(ctx context.Context, teamID uint64) (int, error)
	ListTeamMembers(ctx context.Context, teamID uint64) ([]TeamMember, error)
	GetTeamMember(ctx context.Context, teamID, userID uint64) (TeamMember, error)
	// AddTeamMember 添加成员（role 仅 admin/operator/viewer；owner 不可直接授予）。
	AddTeamMember(ctx context.Context, teamID, userID uint64, role TeamRole) error
	// AddTeamMemberCapped 在团队行锁 + 事务内校验成员数上限后添加（saas）。
	// 超过 maxMembers 返回 ErrLimit。
	AddTeamMemberCapped(ctx context.Context, teamID, userID uint64, role TeamRole, maxMembers int) error
	// SetTeamMemberRole 修改成员角色；不能设置或修改 owner（返回 ErrOwnerImmutable）。
	SetTeamMemberRole(ctx context.Context, teamID, userID uint64, role TeamRole) error
	// RemoveTeamMember 移除成员；owner 不可被移除（返回 ErrOwnerImmutable）。
	RemoveTeamMember(ctx context.Context, teamID, userID uint64) error
	// TransferTeamOwner 在团队行锁/事务内先降旧 owner 为 admin、再升目标为 owner，
	// 保证任意时刻恰有一个 owner（目标须为团队成员）。
	TransferTeamOwner(ctx context.Context, teamID, newOwnerID uint64) error
	CountUserTeams(ctx context.Context, userID uint64) (int, error)
	CountTeamMembers(ctx context.Context, teamID uint64) (int, error)
	// ListTeams 返回全部团队（启动 owner 校验用）。
	ListTeams(ctx context.Context) ([]Team, error)
	// ListTeamOwners 返回全部团队的 owner 成员关系（启动校验用）。
	ListTeamOwners(ctx context.Context) ([]TeamMember, error)

	// DeleteTokensCreatedBy 撤销该用户在团队各网络创建的 enroll token（离职回收）。
	// 返回删除条数。
	DeleteTokensCreatedBy(ctx context.Context, teamID, userID uint64) (int, error)
	// DeleteTokensForTeam 撤销团队全部 enroll token（团队停用处置），返回条数。
	DeleteTokensForTeam(ctx context.Context, teamID uint64) (int, error)
	// RevokeTeamNodes 是显式硬处置：在事务/写锁内删除团队全部网络的节点、
	// 路由、known_peers、节点配置与 enroll token（使网关重新入网须新 token），
	// 递增 revision，返回被删除的节点数。团队不存在 → ErrNotFound。
	// 停用团队仍是控制面语义；本操作用于需要立即断流的场景。
	RevokeTeamNodes(ctx context.Context, teamID uint64) (int, error)
	// DeleteTeamInvitesCreatedBy 撤销该用户在团队创建的邀请（离职回收/T2 预留）。
	DeleteTeamInvitesCreatedBy(ctx context.Context, teamID, userID uint64) (int, error)
	// DeleteTeamInvites 撤销团队全部邀请（含未使用；团队停用处置），返回条数。
	DeleteTeamInvites(ctx context.Context, teamID uint64) (int, error)

	// —— API Token（机器凭据；角色每次请求实时解析）——

	// CreateAPITokenCapped 在 (user, team) 行锁 + 事务内校验该用户在该团队的
	// API Token 数上限后创建（saas；maxPerUserTeam<=0 表示不启用上限）。
	// tokenHash 为明文令牌的 sha256；哈希重复 → ErrExists；超过 → ErrLimit。
	CreateAPITokenCapped(ctx context.Context, tok APIToken, tokenHash []byte, maxPerUserTeam int) (uint64, error)
	// ListAPITokens 返回该用户在该团队的令牌（不含哈希），按 id 升序。
	ListAPITokens(ctx context.Context, userID, teamID uint64) ([]APIToken, error)
	// DeleteAPIToken 吊销 (user, team) 作用域内的令牌；不存在 → ErrNotFound。
	DeleteAPIToken(ctx context.Context, userID, teamID, id uint64) error
	// GetAPITokenByHash 按哈希解析令牌（返回 id/user/team/expiry/last_used，无哈希）。
	// 是否过期由调用方判断。
	GetAPITokenByHash(ctx context.Context, tokenHash []byte) (APIToken, error)
	// TouchAPIToken 更新 last_used_at；不存在 → ErrNotFound。
	TouchAPIToken(ctx context.Context, id uint64, at time.Time) error
	// DeleteAPITokensForUser 删除该用户全部 API Token（密码重置/禁用），返回条数。
	DeleteAPITokensForUser(ctx context.Context, userID uint64) (int, error)
	// DeleteAPITokensForUserTeam 删除该用户在该团队的全部 API Token，返回条数。
	DeleteAPITokensForUserTeam(ctx context.Context, userID, teamID uint64) (int, error)
	// DeleteAPITokensForTeam 删除团队全部 API Token（团队停用处置），返回条数。
	DeleteAPITokensForTeam(ctx context.Context, teamID uint64) (int, error)

	// —— TOTP 恢复码（仅存哈希、单次使用）——

	// SetUserRecoveryCodes 全量替换该用户的恢复码（先删后插，幂等）。
	SetUserRecoveryCodes(ctx context.Context, userID uint64, codeHashes [][]byte) error
	// ConsumeRecoveryCode 原子单次消费；未知/已用 → ErrNotFound。
	ConsumeRecoveryCode(ctx context.Context, userID uint64, codeHash []byte, now time.Time) error
	// DeleteUserRecoveryCodes 删除该用户全部恢复码（幂等）。
	DeleteUserRecoveryCodes(ctx context.Context, userID uint64) error

	// —— 清理 ——

	// DeleteUnverifiedUsersBefore 删除 email_verified=false 且 created_at<before 的
	// 用户，返回删除用户数。所属个人团队一并删除（详见实现注释）；仍为某非个人
	// 团队 owner 的用户被跳过，避免产生无 owner 团队。
	DeleteUnverifiedUsersBefore(ctx context.Context, before time.Time) (int, error)

	// AppendAudit 在 (scope, scope_id) 链上事务性追加一条审计记录：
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
	// VerifyAudit 重算 (scope, scope_id) 链：缺失 chain_seq、prev_hash 不匹配、
	// hash 不匹配、链头与末行不一致均返回断点；legacy（hash_version=0）跳过。
	VerifyAudit(ctx context.Context, scope string, scopeID uint64) ([]AuditBreak, error)
	// VerifyAll 校验全部链（链头 + 链化行涉及的 scope/scope_id）。
	VerifyAll(ctx context.Context) ([]AuditBreak, error)
	// ListAuditRange 按范围返回审计（chained+legacy），按 id 升序；AfterID 为
	// 流式导出游标。limit 缺省 500、上限 1000。
	ListAuditRange(ctx context.Context, f AuditRangeFilter) ([]AuditEvent, error)
	// CountAuditRange 统计范围内审计行数，最多扫描 limit+1 行：返回值 > limit
	// 表示存在额外行（用于导出在开始流式输出前判断是否截断，避免恰好 limit
	// 行被误报）。limit<=0 时使用 defaultAuditRangeLimit。
	CountAuditRange(ctx context.Context, f AuditRangeFilter, limit int) (int, error)
	// ListTeamAudit 返回团队维度审计（不含账户级行），按 id 降序；limit 默认
	// 100、上限 500；beforeID>0 时仅返回 id<beforeID 的记录（分页）。
	ListTeamAudit(ctx context.Context, teamID uint64, limit int, beforeID uint64) ([]AuditEvent, error)
	// ListAudit 返回跨团队/平台审计（scope/team/actor/action 过滤），按 id 降序；
	// limit 默认 100、上限 500；beforeID>0 时仅返回 id<beforeID 的记录。
	ListAudit(ctx context.Context, f AuditFilter) ([]AuditEvent, error)

	Close() error
}
