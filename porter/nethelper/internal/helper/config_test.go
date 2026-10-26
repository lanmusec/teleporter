package helper

import (
	"net/netip"
	"os"
	"strings"
	"testing"

	"github.com/lanmusec/teleporter/shared/helperapi"
)

func TestParseCaptureConfig(t *testing.T) {
	cfg, err := parseCaptureConfig("10.240.0.7", []string{"10.241.0.0/24", "10.242.0.0/16"}, "tporter0", 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Routes) != 2 || cfg.MTU != 1350 || cfg.VIP.String() != "10.240.0.7" {
		t.Fatalf("cfg = %+v", cfg)
	}
	if !cfg.dstAllowed(mustAddr(t, "10.242.1.2")) || cfg.dstAllowed(mustAddr(t, "10.243.0.1")) {
		t.Fatal("route lookup is wrong")
	}
}

func TestParseCaptureConfigRejects(t *testing.T) {
	cases := []struct {
		name   string
		vip    string
		routes []string
		tun    string
		mtu    int
		want   string
	}{
		{"bad vip", "nope", []string{"10.241.0.0/24"}, "tporter0", 0, "virtual_ip"},
		{"ipv6 vip", "fd00::1", []string{"10.241.0.0/24"}, "tporter0", 0, "virtual_ip"},
		{"no routes", "10.240.0.7", nil, "tporter0", 0, "routes"},
		{"default route", "10.240.0.7", []string{"0.0.0.0/0"}, "tporter0", 0, "default route"},
		{"host bits", "10.240.0.7", []string{"10.241.0.1/24"}, "tporter0", 0, "host bits"},
		{"overlap", "10.240.0.7", []string{"10.241.0.0/16", "10.241.1.0/24"}, "tporter0", 0, "overlap"},
		{"ipv6 route", "10.240.0.7", []string{"fd00::/64"}, "tporter0", 0, "IPv4"},
		{"vip in route", "10.240.0.7", []string{"10.240.0.0/24"}, "tporter0", 0, "virtual IP"},
		{"bad tun", "10.240.0.7", []string{"10.241.0.0/24"}, "../x", 0, "tun_name"},
		{"long tun", "10.240.0.7", []string{"10.241.0.0/24"}, "tporter0123456789", 0, "tun_name"},
		{"bad mtu", "10.240.0.7", []string{"10.241.0.0/24"}, "tporter0", 100, "mtu"},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			_, err := parseCaptureConfig(tt.vip, tt.routes, tt.tun, tt.mtu)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error = %v, want %q", err, tt.want)
			}
		})
	}
}

func TestParseCaptureConfigTargets(t *testing.T) {
	cfg, err := parseCaptureConfigTargets("10.240.0.7", []string{"10.241.1.0/24"}, "tporter0", 0,
		[]helperapi.TargetRoutePlan{{
			TargetID: 3, NetworkUID: 7, VirtualAddress: "10.241.1.90", RealAddress: "192.168.1.10",
		}})
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Targets) != 1 || cfg.Targets[0].id != 3 || !cfg.Targets[0].hasReal {
		t.Fatalf("targets = %+v", cfg.Targets)
	}
	if _, err := parseCaptureConfigTargets("10.240.0.7", []string{"10.241.1.0/24"}, "tporter0", 0,
		[]helperapi.TargetRoutePlan{{
			TargetID: 3, NetworkUID: 7, VirtualAddress: "10.242.1.90",
		}}); err == nil {
		t.Fatal("out-of-route target accepted")
	}
}

func TestAllowedAddrIncludesSelectedTargets(t *testing.T) {
	cfg, err := parseCaptureConfig("10.240.0.7", []string{"10.241.1.0/24"}, "tporter0", 0)
	if err != nil {
		t.Fatal(err)
	}
	a := &activeCapture{cfg: cfg}
	a.setTargetAccess([]helperapi.TargetRouteResult{
		{TargetID: 1, NetworkUID: 7, AccessAddress: "192.168.1.10",
			AccessMode: helperapi.AccessModeReal, RouteState: helperapi.RouteStateActive},
		{TargetID: 2, NetworkUID: 7, AccessAddress: "10.241.1.91",
			AccessMode: helperapi.AccessModeVirtual, RouteState: helperapi.RouteStateFallback},
	})
	for _, raw := range []string{"192.168.1.10", "10.241.1.91", "10.241.1.99"} {
		if !a.allowedAddr(mustAddr(t, raw)) {
			t.Fatalf("%s rejected", raw)
		}
	}
	if a.allowedAddr(mustAddr(t, "192.168.2.10")) {
		t.Fatal("unselected real target address admitted")
	}
}

func TestJournalRoundTrip(t *testing.T) {
	dir := t.TempDir()
	store := newJournalStore(dir)
	j := &journal{
		State: "applying", Interface: "tporter0", VirtualIP: "10.240.0.7",
		Routes: []string{"10.241.0.0/24"}, TargetRoutes: []string{"192.168.1.10/32", "192.168.2.10/32"},
	}
	if err := store.save(j); err != nil {
		t.Fatal(err)
	}
	got, err := store.load()
	if err != nil || got == nil {
		t.Fatalf("load = %+v, %v", got, err)
	}
	if got.State != "applying" || got.VirtualIP != "10.240.0.7" ||
		len(got.TargetRoutes) != 2 || got.TargetRoutes[0] != "192.168.1.10/32" {
		t.Fatalf("journal = %+v", got)
	}
	if err := store.clear(); err != nil {
		t.Fatal(err)
	}
	got, err = store.load()
	if err != nil || got != nil {
		t.Fatalf("load after clear = %+v, %v", got, err)
	}
}

func TestJournalLoadsLegacyVersion(t *testing.T) {
	dir := t.TempDir()
	store := newJournalStore(dir)
	legacy := `{"version":1,"state":"active","interface":"tporter0","virtual_ip":"10.240.0.7","routes":["10.241.0.0/24"]}`
	if err := os.WriteFile(store.path, []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := store.load()
	if err != nil || got == nil || len(got.TargetRoutes) != 0 {
		t.Fatalf("legacy journal = %+v, %v", got, err)
	}
}

func TestJournalRejectsInvalidTargetRoutes(t *testing.T) {
	store := newJournalStore(t.TempDir())
	base := journal{
		State: "active", Interface: "tporter0", VirtualIP: "10.240.0.7",
		Routes: []string{"10.241.0.0/24"},
	}
	for _, raw := range []string{"192.168.1.0/24", "192.168.1.10", "fd00::1/128", "bad"} {
		item := base
		item.TargetRoutes = []string{raw}
		if err := store.save(&item); err == nil {
			t.Fatalf("target route %q accepted", raw)
		}
	}
	item := base
	item.TargetRoutes = []string{"192.168.1.10/32", "192.168.1.10/32"}
	if err := store.save(&item); err == nil {
		t.Fatal("duplicate target route accepted")
	}
}

func TestJournalRejectsInvalid(t *testing.T) {
	dir := t.TempDir()
	store := newJournalStore(dir)
	if err := store.save(&journal{State: "bogus", Interface: "tporter0", VirtualIP: "10.240.0.7", Routes: []string{"10.241.0.0/24"}}); err == nil {
		t.Fatal("invalid state accepted")
	}
	if err := store.save(&journal{State: "active", Interface: "tporter0", VirtualIP: "nope", Routes: []string{"10.241.0.0/24"}}); err == nil {
		t.Fatal("invalid VIP accepted")
	}
}

func mustAddr(t *testing.T, raw string) netip.Addr {
	t.Helper()
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		t.Fatal(err)
	}
	return addr
}
