package store

import (
	"context"
	"errors"
	"time"

	"github.com/njarr/overlink/internal/acl"
)

// Vnet 是一个真实网段到虚拟段的分配结果。
type Vnet struct {
	RealSubnet string `json:"real_subnet"`
	Cidr       string `json:"vnet_cidr"`
	GatewayVIP string `json:"gateway_vip"`
}

// Network 是组网（多租户隔离单元）；网关单归属，跨网不可发现/不可路由。
// DefaultConfig 是网络默认业务配置（建网时种子化为系统默认），对网内所有
// 未被节点覆盖的项生效；ConfigRevision 随默认配置变更递增。
type Network struct {
	ID             string     `json:"id"`
	Name           string     `json:"name"`
	CreatedAt      time.Time  `json:"created_at"`
	DefaultConfig  NodeConfig `json:"default_config"`
	ConfigRevision uint64     `json:"config_revision"`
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
	Network          string    `json:"network"`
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

// Route 以虚拟段为路由目标（vnet_cidr 全局唯一；不同组网可以存在相同的真实网段）。
type Route struct {
	VnetCIDR string `json:"vnet_cidr"`
	Subnet   string `json:"real_subnet"`
	PeerID   string `json:"peer_id"`
	Network  string `json:"network"`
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
type Token struct {
	ID        string    `json:"id"`
	Network   string    `json:"network"`
	ExpiresAt time.Time `json:"expires_at"`
	UsesLeft  int       `json:"uses_left"`
	UsedBy    []string  `json:"used_by"` // 使用过该令牌的 PeerID（按使用顺序）
	CreatedAt time.Time `json:"created_at"`
}

// VnetSegment 是虚拟地址空间的一段分配。owner 当前为网络
// （owner_type="network"、owner_id=网络 ID）；owner_type/owner_id 的间接化与
// parent_id 层级为多用户/多租户预留——未来"池 → 租户段 → 网络段"仅增数据不改结构。
type VnetSegment struct {
	ID        uint64    `json:"id"`
	Cidr      string    `json:"cidr"`
	ParentID  *uint64   `json:"parent_id,omitempty"`
	OwnerType string    `json:"owner_type"`
	OwnerID   string    `json:"owner_id"`
	CreatedAt time.Time `json:"created_at"`
}

// KnownPeer 是"曾入网"凭据：首次入网时由中心绑定身份与归属；
// 删除即吊销（再入网须新 token）。不随租约过期。
type KnownPeer struct {
	PeerID          string    `json:"peer_id"`
	Network         string    `json:"network"`
	FirstEnrolledAt time.Time `json:"first_enrolled_at"`
}

var ErrNotFound = errors.New("store: not found")

// ErrExists 表示目标（如组网 ID）已存在。
var ErrExists = errors.New("store: already exists")

// ErrTokenExpired / ErrTokenExhausted 是令牌校验失败的分类结果。
var (
	ErrTokenExpired   = errors.New("store: token expired")
	ErrTokenExhausted = errors.New("store: token exhausted")
)

type Store interface {
	// CreateNetwork 创建组网；ID 已存在返回 ErrExists。
	// DefaultConfig 为零值时种子化为 SystemDefaultConfig。
	CreateNetwork(ctx context.Context, n Network) error
	GetNetwork(ctx context.Context, id string) (Network, error)
	ListNetworks(ctx context.Context) ([]Network, error)
	// DeleteNetwork 删除组网（是否允许删除由调用方按节点占用判断）；不存在返回 ErrNotFound。
	DeleteNetwork(ctx context.Context, id string) error
	// UpdateNetworkConfig 替换网络默认业务配置并递增 config_revision，返回新 revision。
	UpdateNetworkConfig(ctx context.Context, network string, cfg NodeConfig) (uint64, error)

	// GetAdminPasswordHash 返回运行时修改的管理员密码 hash（空 = 未设置，回退配置）。
	GetAdminPasswordHash(ctx context.Context) (string, error)
	// SetAdminPasswordHash 持久化管理员密码 hash（覆盖配置文件中的初始值）。
	SetAdminPasswordHash(ctx context.Context, hash string) error

	// —— 虚拟段分配（owner 间接化与 parent 层级为多用户/多租户预留）——

	// CreateVnetSegment 写入段分配；同 owner 已存在返回 ErrExists。
	CreateVnetSegment(ctx context.Context, seg VnetSegment) error
	// GetVnetSegmentByOwner 按 owner 读取段；不存在返回 ErrNotFound。
	GetVnetSegmentByOwner(ctx context.Context, ownerType, ownerID string) (VnetSegment, error)
	ListVnetSegments(ctx context.Context) ([]VnetSegment, error)
	// UpdateVnetSegment 调整该 owner 的段 CIDR；不存在返回 ErrNotFound。
	UpdateVnetSegment(ctx context.Context, ownerType, ownerID, cidr string) error
	// DeleteVnetSegment 删除段分配；不存在返回 ErrNotFound。
	DeleteVnetSegment(ctx context.Context, ownerType, ownerID string) error

	// GetNodeConfig 读取节点覆盖与其 revision；无覆盖返回 ErrNotFound。
	GetNodeConfig(ctx context.Context, peerID string) (NodeConfigOverride, uint64, error)
	// PutNodeConfig 写入/替换节点覆盖并递增该节点 config_revision，返回新 revision。
	PutNodeConfig(ctx context.Context, peerID, network string, override NodeConfigOverride) (uint64, error)
	// DeleteNodeConfig 删除节点覆盖（吊销时随删）；不存在返回 ErrNotFound。
	DeleteNodeConfig(ctx context.Context, peerID string) error

	// GetRelayConfig 返回中心中继业务配置（未设置时回退系统默认）。
	GetRelayConfig(ctx context.Context) (RelayConfig, error)
	UpdateRelayConfig(ctx context.Context, cfg RelayConfig) error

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
	// ListTokens 返回全部令牌（不含 hash 与明文）。
	ListTokens(ctx context.Context) ([]Token, error)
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

	Close() error
}
