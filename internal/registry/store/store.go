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

type Node struct {
	PeerID           string    `json:"peer_id"`
	Addrs            []string  `json:"addrs"`
	RelayAddrs       []string  `json:"relay_addrs"`
	ReachableSubnets []string  `json:"reachable_subnets"`
	Vnets            []Vnet    `json:"vnets"`
	Version          string    `json:"version"`
	LastSeen         time.Time `json:"last_seen"`
}

// Route 以虚拟段为路由目标（vnet_cidr 全局唯一；不同网络可以存在相同的真实网段）。
type Route struct {
	VnetCIDR string `json:"vnet_cidr"`
	Subnet   string `json:"real_subnet"`
	PeerID   string `json:"peer_id"`
}

// Relay 是中继节点的登记记录。
type Relay struct {
	PeerID          string    `json:"peer_id"`
	Addrs           []string  `json:"addrs"`
	Region          string    `json:"region"`
	MaxReservations uint32    `json:"max_reservations"`
	LastSeen        time.Time `json:"last_seen"`
}

var ErrNotFound = errors.New("store: node not found")

type Store interface {
	// PutNode 写入/替换节点记录并递增 revision，返回新 revision。
	PutNode(ctx context.Context, n Node) (uint64, error)
	// TouchNode 仅更新 LastSeen（续约），不递增 revision。
	TouchNode(ctx context.Context, peerID string, lastSeen time.Time) error
	// ExpireNodes 摘除 LastSeen 早于 before 的节点，返回被摘除的 PeerID（升序）；有删除时递增 revision。
	ExpireNodes(ctx context.Context, before time.Time) ([]string, error)
	GetNode(ctx context.Context, peerID string) (Node, error)
	ListNodes(ctx context.Context) ([]Node, error)
	Routes(ctx context.Context) ([]Route, error)
	Revision(ctx context.Context) (uint64, error)

	// PutRelay 写入/替换中继登记（重复登记即续期；中继不参与 revision）。
	PutRelay(ctx context.Context, r Relay) error
	// ExpireRelays 摘除 LastSeen 早于 before 的中继，返回 PeerID（升序）。
	ExpireRelays(ctx context.Context, before time.Time) ([]string, error)
	ListRelays(ctx context.Context) ([]Relay, error)

	// PutACL 新增（ID=0，分配 ID）或替换（ID>0）规则，递增 revision，
	// 返回持久化后的规则与新 revision。
	PutACL(ctx context.Context, rule acl.Rule) (acl.Rule, uint64, error)
	// DeleteACL 删除规则并递增 revision；不存在返回 ErrNotFound。
	DeleteACL(ctx context.Context, id uint64) (uint64, error)
	ListACL(ctx context.Context) ([]acl.Rule, error)

	Close() error
}
