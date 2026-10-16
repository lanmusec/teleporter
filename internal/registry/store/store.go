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
type Network struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	CreatedAt time.Time `json:"created_at"`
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
	CreateNetwork(ctx context.Context, n Network) error
	GetNetwork(ctx context.Context, id string) (Network, error)
	ListNetworks(ctx context.Context) ([]Network, error)
	// DeleteNetwork 删除组网（是否允许删除由调用方按节点占用判断）；不存在返回 ErrNotFound。
	DeleteNetwork(ctx context.Context, id string) error

	// PutNode 写入/替换节点记录并递增 revision，返回新 revision。
	PutNode(ctx context.Context, n Node) (uint64, error)
	// TouchNode 仅更新 LastSeen（续约），不递增 revision。
	TouchNode(ctx context.Context, peerID string, lastSeen time.Time) error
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
