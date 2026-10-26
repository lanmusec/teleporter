package gateway

import (
	"io"
	"log/slog"
	"net/netip"
	"testing"

	proto "github.com/lanmusec/teleporter/proto"
)

func testSessionManager() *sessionManager {
	return newSessionManager(
		slog.New(slog.NewTextHandler(io.Discard, nil)),
		newGatewayMetrics(),
		func([]byte) error { return nil },
	)
}

func TestSessionDestinationAdmission(t *testing.T) {
	m := testSessionManager()
	m.SetState(
		[]netip.Prefix{netip.MustParsePrefix("10.241.0.0/24")},
		nil,
		[]*proto.OverlayGatewayAccessGrant{
			{Id: 1, RealAddress: "192.168.1.10", VirtualAddress: "10.241.0.10", Enabled: true},
			{Id: 2, RealAddress: "192.168.1.11", VirtualAddress: "10.241.0.11", Enabled: false},
		},
	)

	cases := []struct {
		dst  string
		want bool
	}{
		{"10.241.0.20", true},   // mapped virtual destination
		{"192.168.1.10", true},  // enabled real access grant
		{"192.168.1.11", false}, // disabled access grant
		{"192.168.1.12", false}, // real host without an access grant
		{"203.0.113.1", false},  // outside the overlay
	}
	for _, tc := range cases {
		if got := m.destinationAllowed(netip.MustParseAddr(tc.dst)); got != tc.want {
			t.Fatalf("destinationAllowed(%s) = %t, want %t", tc.dst, got, tc.want)
		}
	}

	m.SetState([]netip.Prefix{netip.MustParsePrefix("10.241.0.0/24")}, nil, nil)
	if m.destinationAllowed(netip.MustParseAddr("192.168.1.10")) {
		t.Fatal("real access grant remained admitted after removal")
	}
}
