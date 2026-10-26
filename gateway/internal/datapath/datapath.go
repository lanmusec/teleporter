// Package datapath owns the Linux TUN, nftables NAT/ACL and per-client routes
// for tgateway.
package datapath

import (
	"context"
	"errors"
	"fmt"
	"net/netip"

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

const (
	// SiteModeReal keeps real addresses on the overlay wire.
	SiteModeReal = "real"
	// SiteModeVirtual uses the center-assigned virtual prefix on the wire.
	SiteModeVirtual = "virtual"
)

// LocalPrefix is one local real/virtual pair together with the endpoint mode
// derived by the center. Local prefixes are used to source site traffic and to
// decide whether an outbound source must be unmapped for validation.
type LocalPrefix struct {
	Real    netip.Prefix
	Virtual netip.Prefix
	Mode    string
}

// SitePrefix is one remote site wire prefix installed on the TUN. The prefix is
// the real prefix for a real-mode site and the virtual prefix for a virtual-mode
// site; nominal real prefixes of virtual sites are never routed.
type SitePrefix struct {
	PeerID string
	Prefix netip.Prefix
	Mode   string
}

// Policy is one complete gateway datapath snapshot. Callers must pass only
// access grants owned by this gateway and remote site wire prefixes accepted by the
// site parser. LocalPrefixes may be empty when site mesh is disabled or the
// local site mode could not be resolved; remote Sites must then be empty.
// Apply is idempotent.
type Policy struct {
	Mappings      []*proto.OverlayPrefixMapping
	Clients       []*proto.OverlayClientBinding
	AccessGrants  []*proto.OverlayGatewayAccessGrant
	LocalPrefixes []LocalPrefix
	Sites         []SitePrefix
	ACL           []*proto.OverlayAclRule
}

// DataPlane is the gateway's L3/NAT data path. Apply is idempotent and must be
// called only after the center returned at least one prefix mapping.
type DataPlane interface {
	Read(p []byte) (int, error)
	Write(p []byte) error
	IfName() string
	Apply(ctx context.Context, policy Policy) error
	Close() error
}

// ApplyStage identifies which part of a failed Apply must be retried or
// diagnosed. Metrics use these strings; treat unknown values as validation.
type ApplyStage string

const (
	StageValidation ApplyStage = "validation"
	StageNft        ApplyStage = "nft"
	StageRoute      ApplyStage = "route"
)

// ApplyError carries the datapath stage that rejected a policy.
type ApplyError struct {
	Stage ApplyStage
	Err   error
}

func (e *ApplyError) Error() string {
	if e == nil {
		return ""
	}
	return fmt.Sprintf("datapath %s: %v", e.Stage, e.Err)
}

func (e *ApplyError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// ErrorStage returns the failing Apply stage, defaulting to validation for
// policies rejected before nftables or routes are touched.
func ErrorStage(err error) string {
	var applyErr *ApplyError
	if errors.As(err, &applyErr) && applyErr.Stage != "" {
		return string(applyErr.Stage)
	}
	if err == nil {
		return ""
	}
	return string(StageValidation)
}

// AccessGrantACLHit is an aggregated nftables ACL counter for rules whose
// destination is one of this gateway's access-grant /32s.
type AccessGrantACLHit struct {
	Mode    string
	Action  string
	Packets uint64
}

// AccessGrantACLCounterReader is implemented by datapaths that can read nftables
// counters. Gateways use it for access-grant real/virtual ACL hit metrics.
type AccessGrantACLCounterReader interface {
	AccessGrantACLCounters(ctx context.Context) ([]AccessGrantACLHit, error)
}
