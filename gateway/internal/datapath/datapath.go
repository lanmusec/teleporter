// Package datapath owns the Linux TUN, nftables NAT/ACL and per-client routes
// for tgateway.
package datapath

import (
	"context"
	"errors"

	proto "github.com/lanmusec/teleporter/proto"
)

// ErrUnsupported is returned on platforms without a tgateway datapath.
var ErrUnsupported = errors.New("tgateway datapath is supported on Linux only")

// Config contains the Linux datapath settings.
type Config struct {
	TunName     string
	MTU         int
	LanIface    string
	SnatAddress string
	Table       string
	// JournalPath records gateway-owned datapath resources so a crash can be
	// cleaned up on the next start. Empty disables crash recovery.
	JournalPath string
}

// DataPlane is the gateway's L3/NAT data path. Apply is idempotent and must be
// called only after the center returned at least one prefix mapping.
type DataPlane interface {
	Read(p []byte) (int, error)
	Write(p []byte) error
	IfName() string
	Apply(ctx context.Context, mappings []*proto.OverlayPrefixMapping, clients []*proto.OverlayClientBinding, rules []*proto.OverlayAclRule) error
	Close() error
}
