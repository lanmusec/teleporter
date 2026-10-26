package protocol

import (
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

func requireFieldNumber(t *testing.T, message proto.Message, name protoreflect.Name, want int32) {
	t.Helper()
	field := message.ProtoReflect().Descriptor().Fields().ByName(name)
	if field == nil {
		t.Fatalf("%T has no field %q", message, name)
	}
	if got := int32(field.Number()); got != want {
		t.Fatalf("%T.%s field number = %d, want %d", message, name, got, want)
	}
}

// TestOverlayContractFieldNumbers pins the wire numbers that old gateways and
// clients already use. New fields must never reuse or renumber these.
func TestOverlayContractFieldNumbers(t *testing.T) {
	requireFieldNumber(t, &OverlayGatewayRegisterRequest{}, "peer_id", 1)
	requireFieldNumber(t, &OverlayGatewayRegisterRequest{}, "real_prefixes", 6)
	requireFieldNumber(t, &OverlayGatewayRegisterRequest{}, "allowed_real_targets", 9)
	requireFieldNumber(t, &OverlayGatewayRegisterRequest{}, "capabilities", 10)

	requireFieldNumber(t, &OverlayGatewaySyncResponse{}, "prefixes", 4)
	requireFieldNumber(t, &OverlayGatewaySyncResponse{}, "sites", 6)
	requireFieldNumber(t, &OverlayGatewaySyncResponse{}, "targets", 7)

	requireFieldNumber(t, &OverlayGatewayEndpoint{}, "relay_addrs", 4)
	requireFieldNumber(t, &OverlayGatewayEndpoint{}, "forward_mode", 8)
	requireFieldNumber(t, &OverlayGatewayEndpoint{}, "capabilities", 9)

	requireFieldNumber(t, &OverlaySite{}, "peer_id", 1)
	requireFieldNumber(t, &OverlaySite{}, "prefixes", 4)
	requireFieldNumber(t, &OverlaySite{}, "capabilities", 6)

	requireFieldNumber(t, &OverlayTarget{}, "virtual_address", 4)
	requireFieldNumber(t, &OverlayTarget{}, "real_address", 5)
	requireFieldNumber(t, &OverlayTarget{}, "gateway_peer_id", 8)
	requireFieldNumber(t, &OverlayTarget{}, "conflict", 10)
	requireFieldNumber(t, &OverlayTarget{}, "unavailable_reason", 12)
}

func appendStringField(b []byte, field protowire.Number, value string) []byte {
	b = protowire.AppendTag(b, field, protowire.BytesType)
	return protowire.AppendString(b, value)
}

// TestOldGatewayRegisterWireDecodes builds bytes exactly as a pre-multi-site
// gateway sends them and verifies the new center still sees all old fields and
// an empty capability list.
func TestOldGatewayRegisterWireDecodes(t *testing.T) {
	var wire []byte
	wire = appendStringField(wire, 1, "old-gateway-peer")
	wire = protowire.AppendTag(wire, 2, protowire.VarintType)
	wire = protowire.AppendVarint(wire, 100)
	wire = appendStringField(wire, 3, "legacy-site")
	wire = appendStringField(wire, 4, "/ip4/127.0.0.1/udp/4001/quic-v1")
	wire = appendStringField(wire, 5, "/ip4/127.0.0.1/udp/4002/quic-v1")
	wire = appendStringField(wire, 6, "192.168.1.0/24")
	wire = protowire.AppendTag(wire, 7, protowire.VarintType)
	wire = protowire.AppendVarint(wire, 1)
	wire = appendStringField(wire, 8, "nat")
	wire = appendStringField(wire, 9, "192.168.1.10")

	var request OverlayGatewayRegisterRequest
	if err := proto.Unmarshal(wire, &request); err != nil {
		t.Fatalf("unmarshal old request: %v", err)
	}
	if string(request.GetPeerId()) != "old-gateway-peer" || request.GetNetworkUid() != 100 ||
		request.GetRegion() != "legacy-site" || len(request.GetRelayAddrs()) != 1 ||
		len(request.GetRealPrefixes()) != 1 || !request.GetOverlayEnabled() ||
		request.GetForwardMode() != "nat" || len(request.GetAllowedRealTargets()) != 1 {
		t.Fatalf("old fields lost: %+v", &request)
	}
	if len(request.GetCapabilities()) != 0 {
		t.Fatalf("old request invented capabilities: %v", request.GetCapabilities())
	}

	// A new gateway adds field 10; the rest of the message stays wire-compatible.
	request.Capabilities = []string{CapabilitySiteMeshV1, CapabilityTargetRealV1}
	data, err := proto.Marshal(&request)
	if err != nil {
		t.Fatalf("marshal new request: %v", err)
	}
	var capabilities []string
	for len(data) > 0 {
		number, typ, n := protowire.ConsumeTag(data)
		if n < 0 {
			t.Fatalf("consume tag: %d", n)
		}
		data = data[n:]
		if number == 10 && typ == protowire.BytesType {
			value, m := protowire.ConsumeString(data)
			if m < 0 {
				t.Fatalf("consume capabilities: %d", m)
			}
			capabilities = append(capabilities, value)
			data = data[m:]
			continue
		}
		m := protowire.ConsumeFieldValue(number, typ, data)
		if m < 0 {
			t.Fatalf("consume field %d: %d", number, m)
		}
		data = data[m:]
	}
	if len(capabilities) != 2 ||
		capabilities[0] != CapabilitySiteMeshV1 ||
		capabilities[1] != CapabilityTargetRealV1 {
		t.Fatalf("capabilities on wire = %v", capabilities)
	}
}

// TestNewSyncResponseRoundTrip covers the site and owner-scoped target fields
// added for multi-site while retaining the old response fields.
func TestNewSyncResponseRoundTrip(t *testing.T) {
	response := &OverlayGatewaySyncResponse{
		PolicyRevision: 7,
		Prefixes: []*OverlayPrefixMapping{{
			RealPrefix: "192.168.1.0/24", VirtualPrefix: "10.241.1.0/24",
		}},
		Sites: []*OverlaySite{{
			PeerId:       []byte("site-a"),
			Region:       "shanghai",
			RelayAddrs:   []string{"/ip4/127.0.0.1/udp/4002/quic-v1"},
			LastSeenUnix: 123,
			Capabilities: []string{CapabilitySiteMeshV1},
			Prefixes: []*OverlaySitePrefix{{
				RealPrefix:    "192.168.1.0/24",
				VirtualPrefix: "10.241.1.0/24",
				Mode:          "virtual",
				ConflictGroup: "conflict-1",
			}},
		}},
		Targets: []*OverlayGatewayTarget{{
			Id: 9, RealAddress: "192.168.1.10", VirtualAddress: "10.241.1.10", Enabled: true,
		}},
	}
	data, err := proto.Marshal(response)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var decoded OverlayGatewaySyncResponse
	if err := proto.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if decoded.GetPolicyRevision() != 7 || len(decoded.GetSites()) != 1 || len(decoded.GetTargets()) != 1 {
		t.Fatalf("decoded response = %+v", &decoded)
	}
	site := decoded.GetSites()[0]
	if site.GetRegion() != "shanghai" || site.GetLastSeenUnix() != 123 ||
		len(site.GetCapabilities()) != 1 ||
		site.GetPrefixes()[0].GetMode() != "virtual" ||
		site.GetPrefixes()[0].GetConflictGroup() != "conflict-1" {
		t.Fatalf("decoded site = %+v", site)
	}
}

func TestSiteDataContract(t *testing.T) {
	if SiteDataID != "/teleporter/site-data/1.0.0" {
		t.Fatalf("SiteDataID = %q", SiteDataID)
	}
}
