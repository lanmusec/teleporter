package protocol

import (
	"fmt"
	"io"

	msgio "github.com/libp2p/go-msgio"
	"google.golang.org/protobuf/proto"
)

// ID is the libp2p protocol name of the registry control protocol.
const ID = "/teleporter/registry/1.0.0"

// ClientID is the libp2p protocol name of the PC client registration/renewal protocol.
const ClientID = "/teleporter/client/1.0.0"

// OverlayID is the overlay control protocol between clients/gateways and the center.
const OverlayID = "/teleporter/overlay/1.0.0"

// OverlayDataID is the overlay data-plane protocol between clients and
// gateways (P0 uses custom length-prefixed IPv4 frames; see
// docs/reference/protocols.md for the protocol contract).
const OverlayDataID = "/teleporter/overlay-data/1.0.0"

// SiteDataID is the site data-plane protocol between gateways; it reuses the
// overlaydata length-prefixed IPv4 frames. All site streams must go through the relay.
const SiteDataID = "/teleporter/site-data/1.0.0"

// Gateway capability names. The center enables data-plane behavior based on
// capability rather than guessing the gateway version.
const (
	// CapabilityAccessGrantRealV1 lets tporter reach access-grant targets by
	// real address and requires gateways to install both the real and virtual
	// access-grant ACLs.
	CapabilityAccessGrantRealV1 = "access-grant-real-v1"
	// CapabilitySiteMeshV1 lets gateways establish site data streams for real prefixes.
	CapabilitySiteMeshV1 = "site-mesh-v1"
	// CapabilitySiteMeshVirtualV1 lets sites with conflicting prefixes reach each
	// other through virtual addresses.
	CapabilitySiteMeshVirtualV1 = "site-mesh-virtual-v1"
)

// MaxMessageSize caps messages at 1 MiB: control messages are all small, so a
// larger one is abnormal.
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
