package platform

import (
	"errors"
	"fmt"
	"net/netip"
	"testing"

	"github.com/lanmusec/teleporter/porter/nethelper/internal/model"
)

func TestNormalizeUpstreamFiltersUnusableServers(t *testing.T) {
	in := []netip.AddrPort{
		netip.MustParseAddrPort("8.8.8.8:53"),
		netip.MustParseAddrPort("127.0.0.1:53"),
		netip.MustParseAddrPort("0.0.0.0:53"),
		netip.MustParseAddrPort("224.0.0.1:53"),
		netip.MustParseAddrPort("198.18.0.2:53"),
		netip.MustParseAddrPort("8.8.8.8:53"),
		netip.MustParseAddrPort("1.1.1.1:53"),
		netip.MustParseAddrPort("[2001:db8::1]:53"),
	}
	got, err := normalizeUpstream(in)
	if err != nil {
		t.Fatal(err)
	}
	want := []netip.AddrPort{
		netip.MustParseAddrPort("8.8.8.8:53"),
		netip.MustParseAddrPort("1.1.1.1:53"),
	}
	if len(got) != len(want) {
		t.Fatalf("got %v want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("server[%d] = %v want %v", i, got[i], want[i])
		}
	}
}

func TestNormalizeUpstreamRejectsEmpty(t *testing.T) {
	_, err := normalizeUpstream([]netip.AddrPort{
		netip.MustParseAddrPort("127.0.0.1:53"),
		netip.MustParseAddrPort("198.18.0.2:53"),
	})
	if err == nil {
		t.Fatal("expected a dns_conflict error")
	}
	var modelErr *model.Error
	if !errors.As(err, &modelErr) || modelErr.Code != "dns_conflict" {
		t.Fatalf("unexpected error %v", err)
	}
}

func TestNormalizeUpstreamCapsServers(t *testing.T) {
	var in []netip.AddrPort
	for i := 0; i < 40; i++ {
		in = append(in, netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, byte(i), 1}), 53))
	}
	got, err := normalizeUpstream(in)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 16 {
		t.Fatalf("got %d servers, want 16", len(got))
	}
}

func TestIsMissingRoute(t *testing.T) {
	for _, marker := range []string{
		"route: writing to routing socket: not in table",
		"delete net 10.0.0.0: no such process",
		"route 10.0.0.0/16 on interface en0 not found",
		"The system cannot find the file specified.",
	} {
		if !isMissingRoute(errors.New(marker)) {
			t.Fatalf("%q should be treated as a missing route", marker)
		}
	}
	if isMissingRoute(errors.New("operation not permitted")) {
		t.Fatal("unrelated errors must not be treated as a missing route")
	}
	if isMissingRoute(fmt.Errorf("wrapped: %w", errors.New("device busy"))) {
		t.Fatal("unrelated wrapped errors must not be treated as a missing route")
	}
}
