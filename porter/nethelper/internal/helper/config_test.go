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

func TestParseCaptureConfigAccessGrants(t *testing.T) {
	cfg, err := parseCaptureConfigAccessGrants("10.240.0.7", []string{"10.241.1.0/24"}, "tporter0", 0,
		[]helperapi.AccessGrantRoutePlan{{
			AccessGrantID: 3, NetworkUID: 7, VirtualAddress: "10.241.1.90", RealAddress: "192.168.1.10",
		}})
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.AccessGrants) != 1 || cfg.AccessGrants[0].id != 3 || !cfg.AccessGrants[0].hasReal {
		t.Fatalf("access grants = %+v", cfg.AccessGrants)
	}
	if _, err := parseCaptureConfigAccessGrants("10.240.0.7", []string{"10.241.1.0/24"}, "tporter0", 0,
		[]helperapi.AccessGrantRoutePlan{{
			AccessGrantID: 3, NetworkUID: 7, VirtualAddress: "10.242.1.90",
		}}); err == nil {
		t.Fatal("out-of-route access grant accepted")
	}
}

func TestAllowedAddrIncludesSelectedAccessGrants(t *testing.T) {
	cfg, err := parseCaptureConfig("10.240.0.7", []string{"10.241.1.0/24"}, "tporter0", 0)
	if err != nil {
		t.Fatal(err)
	}
	a := &activeCapture{cfg: cfg}
	a.setAccessGrantAccess([]helperapi.AccessGrantRouteResult{
		{AccessGrantID: 1, NetworkUID: 7, AccessAddress: "192.168.1.10",
			AccessMode: helperapi.AccessModeReal, RouteState: helperapi.RouteStateActive},
		{AccessGrantID: 2, NetworkUID: 7, AccessAddress: "10.241.1.91",
			AccessMode: helperapi.AccessModeVirtual, RouteState: helperapi.RouteStateFallback},
	})
	for _, raw := range []string{"192.168.1.10", "10.241.1.91", "10.241.1.99"} {
		if !a.allowedAddr(mustAddr(t, raw)) {
			t.Fatalf("%s rejected", raw)
		}
	}
	if a.allowedAddr(mustAddr(t, "192.168.2.10")) {
		t.Fatal("unselected real access-grant address admitted")
	}
}

func TestJournalRoundTrip(t *testing.T) {
	dir := t.TempDir()
	store := newJournalStore(dir)
	j := &journal{
		State: "applying", Interface: "tporter0", VirtualIP: "10.240.0.7",
		Routes: []string{"10.241.0.0/24"}, AccessGrantRoutes: []string{"192.168.1.10/32", "192.168.2.10/32"},
	}
	if err := store.save(j); err != nil {
		t.Fatal(err)
	}
	got, err := store.load()
	if err != nil || got == nil {
		t.Fatalf("load = %+v, %v", got, err)
	}
	if got.State != "applying" || got.VirtualIP != "10.240.0.7" ||
		len(got.AccessGrantRoutes) != 2 || got.AccessGrantRoutes[0] != "192.168.1.10/32" {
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

func TestJournalLoadsLegacyVersionForCleanup(t *testing.T) {
	dir := t.TempDir()
	store := newJournalStore(dir)
	legacy := `{"version":2,"state":"active","interface":"tporter0","virtual_ip":"10.240.0.7",
		"routes":["10.241.0.0/24"],"target_routes":["192.168.1.10/32"]}`
	if err := os.WriteFile(store.path, []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := store.load()
	if err != nil || got == nil || len(got.AccessGrantRoutes) != 1 ||
		got.AccessGrantRoutes[0] != "192.168.1.10/32" || len(got.LegacyTargetRoutes) != 0 {
		t.Fatalf("legacy journal = %+v, %v", got, err)
	}
	if err := store.save(got); err != nil {
		t.Fatalf("rewrite legacy journal: %v", err)
	}
	raw, err := os.ReadFile(store.path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"version": 3`) ||
		!strings.Contains(string(raw), `"access_grant_routes"`) ||
		strings.Contains(string(raw), `"target_routes"`) {
		t.Fatalf("rewritten journal = %s", raw)
	}
}

func TestJournalRejectsUnknownVersion(t *testing.T) {
	store := newJournalStore(t.TempDir())
	raw := `{"version":9,"state":"active","interface":"tporter0","virtual_ip":"10.240.0.7","routes":["10.241.0.0/24"]}`
	if err := os.WriteFile(store.path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.load(); err == nil || !strings.Contains(err.Error(), "unsupported journal version") {
		t.Fatalf("unknown journal version error = %v", err)
	}
}

func TestJournalV3RejectsLegacyKeys(t *testing.T) {
	store := newJournalStore(t.TempDir())
	raw := `{"version":3,"state":"active","interface":"tporter0","virtual_ip":"10.240.0.7",
		"routes":["10.241.0.0/24"],"target_routes":["192.168.1.10/32"]}`
	if err := os.WriteFile(store.path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.load(); err == nil || !strings.Contains(err.Error(), "legacy target_routes") {
		t.Fatalf("v3 legacy journal error = %v", err)
	}
}

func TestJournalRejectsInvalidAccessGrantRoutes(t *testing.T) {
	store := newJournalStore(t.TempDir())
	base := journal{
		State: "active", Interface: "tporter0", VirtualIP: "10.240.0.7",
		Routes: []string{"10.241.0.0/24"},
	}
	for _, raw := range []string{"192.168.1.0/24", "192.168.1.10", "fd00::1/128", "bad"} {
		item := base
		item.AccessGrantRoutes = []string{raw}
		if err := store.save(&item); err == nil {
			t.Fatalf("access-grant route %q accepted", raw)
		}
	}
	item := base
	item.AccessGrantRoutes = []string{"192.168.1.10/32", "192.168.1.10/32"}
	if err := store.save(&item); err == nil {
		t.Fatal("duplicate access-grant route accepted")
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
