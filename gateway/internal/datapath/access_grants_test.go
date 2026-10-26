package datapath

import (
	"net/netip"
	"testing"

	proto "github.com/lanmusec/teleporter/proto"
)

func testMappings() []prefixMapping {
	return []prefixMapping{{
		real:    netip.MustParsePrefix("192.168.1.0/24"),
		virtual: netip.MustParsePrefix("10.241.0.0/24"),
	}}
}

func TestEnabledRealAccessGrants(t *testing.T) {
	got, err := enabledRealAccessGrants([]*proto.OverlayGatewayAccessGrant{
		{Id: 2, RealAddress: "192.168.1.20", VirtualAddress: "10.241.0.20", Enabled: true},
		{Id: 1, RealAddress: "192.168.1.10", VirtualAddress: "10.241.0.10", Enabled: true},
		{Id: 1, RealAddress: "192.168.1.10", VirtualAddress: "10.241.0.10", Enabled: true},
		{Id: 3, RealAddress: "192.168.1.30", VirtualAddress: "10.241.0.30", Enabled: false},
	}, testMappings())
	if err != nil {
		t.Fatal(err)
	}
	want := []netip.Addr{
		netip.MustParseAddr("192.168.1.10"),
		netip.MustParseAddr("192.168.1.20"),
	}
	if len(got) != len(want) {
		t.Fatalf("access grants = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("access grants = %v, want %v", got, want)
		}
	}
}

func TestEnabledRealAccessGrantsRejectsInvalid(t *testing.T) {
	cases := []*proto.OverlayGatewayAccessGrant{
		{Id: 1, RealAddress: "192.168.2.10", VirtualAddress: "10.241.0.10", Enabled: true},
		{Id: 1, RealAddress: "192.168.1.10", VirtualAddress: "10.242.0.10", Enabled: true},
		{Id: 1, RealAddress: "192.168.1.10", VirtualAddress: "10.241.0.11", Enabled: true},
		{Id: 1, RealAddress: "not-an-ip", VirtualAddress: "10.241.0.10", Enabled: true},
		{Id: 1, RealAddress: "192.168.1.10", Enabled: true},
	}
	for i, accessGrant := range cases {
		if _, err := enabledRealAccessGrants([]*proto.OverlayGatewayAccessGrant{accessGrant}, testMappings()); err == nil {
			t.Fatalf("invalid access grant %d accepted", i)
		}
	}
}
