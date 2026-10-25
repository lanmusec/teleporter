package helper

import (
	"net/netip"
	"strings"
	"testing"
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

func TestJournalRoundTrip(t *testing.T) {
	dir := t.TempDir()
	store := newJournalStore(dir)
	j := &journal{State: "applying", Interface: "tporter0", VirtualIP: "10.240.0.7", Routes: []string{"10.241.0.0/24"}}
	if err := store.save(j); err != nil {
		t.Fatal(err)
	}
	got, err := store.load()
	if err != nil || got == nil {
		t.Fatalf("load = %+v, %v", got, err)
	}
	if got.State != "applying" || got.VirtualIP != "10.240.0.7" {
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
