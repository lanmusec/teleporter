// These tests pin the current wire contract. They are regression guards for
// this version, not a backward-compatibility promise: center, relay, gateway
// and every client are deployed together.
package protocol

import (
	"testing"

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

func TestOverlaySessionContractFieldNumbers(t *testing.T) {
	requireFieldNumber(t, &OverlaySessionAuthorization{}, "version", 1)
	requireFieldNumber(t, &OverlaySessionAuthorization{}, "session_tag", 2)
	requireFieldNumber(t, &OverlaySessionAuthorization{}, "user_id", 3)
	requireFieldNumber(t, &OverlaySessionAuthorization{}, "device_id", 4)
	requireFieldNumber(t, &OverlaySessionAuthorization{}, "peer_id", 5)
	requireFieldNumber(t, &OverlaySessionAuthorization{}, "gateway_peer_id", 6)
	requireFieldNumber(t, &OverlaySessionAuthorization{}, "virtual_ip", 7)
	requireFieldNumber(t, &OverlaySessionAuthorization{}, "policy_revision", 8)
	requireFieldNumber(t, &OverlaySessionAuthorization{}, "issued_at", 9)
	requireFieldNumber(t, &OverlaySessionAuthorization{}, "expires_at", 10)
	requireFieldNumber(t, &OverlaySessionAuthorization{}, "grants", 11)
	requireFieldNumber(t, &OverlaySessionAuthorization{}, "signature", 12)

	requireFieldNumber(t, &OverlaySessionGrant{}, "access_grant_id", 1)
	requireFieldNumber(t, &OverlaySessionGrant{}, "network_uid", 2)
	requireFieldNumber(t, &OverlaySessionGrant{}, "dest_prefix", 3)
	requireFieldNumber(t, &OverlaySessionGrant{}, "protocol", 4)
	requireFieldNumber(t, &OverlaySessionGrant{}, "ports", 5)
	requireFieldNumber(t, &OverlaySessionGrant{}, "mode", 6)

	requireFieldNumber(t, &OverlayJoinResponse{}, "session_tag", 11)
	requireFieldNumber(t, &OverlayJoinResponse{}, "session_authorizations", 12)
	requireFieldNumber(t, &OverlaySyncRequest{}, "session_tag", 3)
	requireFieldNumber(t, &OverlaySyncResponse{}, "session_tag", 10)
	requireFieldNumber(t, &OverlaySyncResponse{}, "session_authorizations", 11)
	requireFieldNumber(t, &OverlayHeartbeatRequest{}, "session_tag", 5)
	requireFieldNumber(t, &OverlayHeartbeatResponse{}, "session_tag", 3)
	requireFieldNumber(t, &OverlayHeartbeatResponse{}, "session_authorizations", 4)
	requireFieldNumber(t, &OverlayGatewayRegisterResponse{}, "center_public_key", 5)
	requireFieldNumber(t, &OverlayClientBinding{}, "user_id", 6)
}

// TestOverlayContractFieldNumbers pins the wire numbers that old gateways and
// clients already use. New fields must never reuse or renumber these.
func TestOverlayContractFieldNumbers(t *testing.T) {
	requireFieldNumber(t, &OverlayGatewayRegisterRequest{}, "peer_id", 1)
	requireFieldNumber(t, &OverlayGatewayRegisterRequest{}, "real_prefixes", 6)
	requireFieldNumber(t, &OverlayGatewayRegisterRequest{}, "allowed_real_addresses", 9)
	requireFieldNumber(t, &OverlayGatewayRegisterRequest{}, "capabilities", 10)

	requireFieldNumber(t, &OverlayGatewaySyncResponse{}, "prefixes", 4)
	requireFieldNumber(t, &OverlayGatewaySyncResponse{}, "sites", 6)
	requireFieldNumber(t, &OverlayGatewaySyncResponse{}, "access_grants", 7)

	requireFieldNumber(t, &OverlayGatewayEndpoint{}, "relay_addrs", 4)
	requireFieldNumber(t, &OverlayGatewayEndpoint{}, "forward_mode", 8)
	requireFieldNumber(t, &OverlayGatewayEndpoint{}, "capabilities", 9)
	requireFieldNumber(t, &OverlayGatewayEndpoint{}, "display_name", 10)

	requireFieldNumber(t, &OverlayRelay{}, "peer_id", 1)
	requireFieldNumber(t, &OverlayRelay{}, "display_name", 2)

	requireFieldNumber(t, &OverlaySite{}, "peer_id", 1)
	requireFieldNumber(t, &OverlaySite{}, "prefixes", 4)
	requireFieldNumber(t, &OverlaySite{}, "capabilities", 6)

	requireFieldNumber(t, &OverlayJoinResponse{}, "access_grants", 9)
	requireFieldNumber(t, &OverlayJoinResponse{}, "relays", 10)
	requireFieldNumber(t, &OverlaySyncResponse{}, "access_grants", 8)
	requireFieldNumber(t, &OverlaySyncResponse{}, "relays", 9)

	requireFieldNumber(t, &OverlayAccessGrant{}, "virtual_address", 4)
	requireFieldNumber(t, &OverlayAccessGrant{}, "real_address", 5)
	requireFieldNumber(t, &OverlayAccessGrant{}, "gateway_peer_id", 8)
	requireFieldNumber(t, &OverlayAccessGrant{}, "conflict", 10)
	requireFieldNumber(t, &OverlayAccessGrant{}, "unavailable_reason", 12)

	requireFieldNumber(t, &OverlayAccessGrantPermission{}, "protocol", 1)
	requireFieldNumber(t, &OverlayAccessGrantPermission{}, "ports", 2)

	// OverlayAuditEvent.target is a generic audit object, not access-grant
	// naming, so it keeps its original number.
	requireFieldNumber(t, &OverlayAuditEvent{}, "target", 5)
}

// TestOverlayLegacyNamesRemoved ensures the access-grant cutover leaves no
// target-named proto messages or fields behind.
func TestOverlayLegacyNamesRemoved(t *testing.T) {
	file := (&OverlayAccessGrant{}).ProtoReflect().Descriptor().ParentFile()

	for _, name := range []protoreflect.Name{
		"OverlayAccessGrant",
		"OverlayAccessGrantPermission",
		"OverlayGatewayAccessGrant",
	} {
		if file.Messages().ByName(name) == nil {
			t.Fatalf("message %q is missing", name)
		}
	}
	for _, name := range []protoreflect.Name{
		"OverlayTarget",
		"OverlayTargetPermission",
		"OverlayGatewayTarget",
	} {
		if file.Messages().ByName(name) != nil {
			t.Fatalf("legacy message %q still exists", name)
		}
	}

	messages := file.Messages()
	for i := 0; i < messages.Len(); i++ {
		message := messages.Get(i)
		fields := message.Fields()
		for j := 0; j < fields.Len(); j++ {
			field := fields.Get(j)
			switch field.Name() {
			case "targets", "allowed_real_targets":
				t.Fatalf("legacy field %s.%s still exists", message.Name(), field.Name())
			case "target":
				if message.Name() != "OverlayAuditEvent" || field.Number() != 5 {
					t.Fatalf("unexpected target field %s.%s=%d", message.Name(), field.Name(), field.Number())
				}
			}
		}
	}

	if got := CapabilityAccessGrantRealV1; got != "access-grant-real-v1" {
		t.Fatalf("CapabilityAccessGrantRealV1 = %q", got)
	}
}

// TestNewSyncResponseRoundTrip covers the site and owner-scoped access grant
// fields added for multi-site while retaining the old response fields.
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
		AccessGrants: []*OverlayGatewayAccessGrant{{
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
	if decoded.GetPolicyRevision() != 7 || len(decoded.GetSites()) != 1 || len(decoded.GetAccessGrants()) != 1 {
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

func TestOverlayACLContractRemoved(t *testing.T) {
	file := (&OverlayJoinResponse{}).ProtoReflect().Descriptor().ParentFile()
	if file.Messages().ByName("OverlayAclRule") != nil {
		t.Fatal("OverlayAclRule still exists")
	}
	for _, message := range []proto.Message{
		&OverlayJoinResponse{},
		&OverlaySyncResponse{},
		&OverlayGatewaySyncResponse{},
	} {
		if field := message.ProtoReflect().Descriptor().Fields().ByName("acl"); field != nil {
			t.Fatalf("%T.acl still exists as field %d", message, field.Number())
		}
	}
}

func TestClientDeviceConflictCodeRemoved(t *testing.T) {
	if name, ok := ClientError_Code_name[4]; ok {
		t.Fatalf("client code 4 is still %q", name)
	}
	if _, ok := ClientError_Code_value["CODE_DEVICE_CONFLICT"]; ok {
		t.Fatal("CODE_DEVICE_CONFLICT still exists")
	}
}
