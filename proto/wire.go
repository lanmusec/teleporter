package protocol

import (
	"fmt"
	"io"

	msgio "github.com/libp2p/go-msgio"
	"google.golang.org/protobuf/proto"
)

// ID 是注册中心控制协议的 libp2p 协议名。
const ID = "/teleporter/registry/1.0.0"

// ClientID 是 PC 客户端注册/续签协议的 libp2p 协议名。
const ClientID = "/teleporter/client/1.0.0"

// OverlayID 是客户端/网关与中心的 overlay 控制协议。
const OverlayID = "/teleporter/overlay/1.0.0"

// OverlayDataID 是客户端与网关的 overlay 数据面协议（P0 使用自定义
// length-prefixed IPv4 帧；v1 设计见 docs/l3-overlay-client-access-design.md）。
const OverlayDataID = "/teleporter/overlay-data/1.0.0"

// SiteDataID 是 gateway 之间的站点数据面协议，复用 overlaydata 的
// length-prefixed IPv4 帧。所有站点流必须经 relay。
const SiteDataID = "/teleporter/site-data/1.0.0"

// Gateway capability 名称。中心按 capability 启用对应数据面行为，不猜测
// gateway 版本。
const (
	// CapabilityAccessGrantRealV1 允许 tporter 以真实地址访问访问授权资源，
	// 并要求网关同时下发 real/virtual 两组访问授权 ACL。
	CapabilityAccessGrantRealV1 = "access-grant-real-v1"
	// CapabilitySiteMeshV1 允许 gateway 之间建立真实前缀站点数据流。
	CapabilitySiteMeshV1 = "site-mesh-v1"
	// CapabilitySiteMeshVirtualV1 允许冲突前缀的虚拟地址站点互访。
	CapabilitySiteMeshVirtualV1 = "site-mesh-virtual-v1"
)

// MaxMessageSize 上限 1 MiB：控制消息都很小，超限视为异常。
const MaxMessageSize = 1 << 20

func WriteMsg(w io.Writer, m proto.Message) error {
	b, err := proto.Marshal(m)
	if err != nil {
		return fmt.Errorf("marshal: %w", err)
	}
	if err := msgio.NewVarintWriter(w).WriteMsg(b); err != nil {
		return fmt.Errorf("write frame: %w", err)
	}
	return nil
}

func ReadMsg(r io.Reader, m proto.Message) error {
	b, err := msgio.NewVarintReaderSize(r, MaxMessageSize).ReadMsg()
	if err != nil {
		return fmt.Errorf("read frame: %w", err)
	}
	if err := proto.Unmarshal(b, m); err != nil {
		return fmt.Errorf("unmarshal: %w", err)
	}
	return nil
}
