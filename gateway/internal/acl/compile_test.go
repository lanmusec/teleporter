package acl

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	proto "github.com/lanmusec/teleporter/proto"
)

func prefixes() []netip.Prefix { return []netip.Prefix{netip.MustParsePrefix("10.241.0.0/24")} }

func clients() []*proto.OverlayClientBinding {
	return []*proto.OverlayClientBinding{
		{DeviceId: 7, PeerId: []byte("p7"), VirtualIp: "10.240.0.1"},
		{DeviceId: 8, PeerId: []byte("p8"), VirtualIp: "10.240.0.2"},
	}
}

func TestCompilePriorityAndDefault(t *testing.T) {
	rules := []*proto.OverlayAclRule{
		{DestPrefix: "10.241.0.80/32", SrcPrefix: "10.240.0.1/32", Protocol: "tcp", Ports: "443", Action: "allow", Enabled: true, Priority: 20},
		{DestPrefix: "10.241.0.80/32", SrcPrefix: "10.240.0.1/32", Protocol: "tcp", Ports: "443", Action: "deny", Enabled: true, Priority: 20},
		{DestPrefix: "10.241.0.0/24", DeviceIds: []uint64{8}, Protocol: "udp", Ports: "53", Action: "allow", Enabled: true, Priority: 10},
		{DestPrefix: "10.241.1.0/24", Protocol: "any", Action: "allow", Enabled: true, Priority: 30},
	}
	res, err := Compile("tpgw", rules, clients(), prefixes(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if res.AllowRules != 2 || res.DenyRules != 1 {
		t.Fatalf("allow=%d deny=%d", res.AllowRules, res.DenyRules)
	}
	body := ""
	for _, r := range res.Rules {
		body += r.Line + "\n"
	}
	if strings.Contains(body, "10.241.1.0/24") {
		t.Fatalf("unmapped destination compiled:\n%s", body)
	}
	if !strings.Contains(body, "ip saddr 10.240.0.2/32 ip daddr 10.241.0.0/24 ip protocol udp udp dport { 53 }") {
		t.Fatalf("device rule missing:\n%s", body)
	}
	denyAt := strings.Index(body, "comment \"acl-deny-2\"")
	allowAt := strings.Index(body, "comment \"acl-allow-1\"")
	if denyAt < 0 || allowAt < 0 || denyAt > allowAt {
		t.Fatalf("equal-priority deny must precede allow:\n%s", body)
	}
}

func TestCompileRealAccessGrantDestination(t *testing.T) {
	rule := &proto.OverlayAclRule{
		DestPrefix: "192.168.1.10/32",
		DeviceIds:  []uint64{7},
		Protocol:   "tcp",
		Ports:      "443",
		Action:     "allow",
		Enabled:    true,
	}
	virtualOnly := prefixes()
	res, err := Compile("tpgw", []*proto.OverlayAclRule{rule}, clients(), virtualOnly, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Rules) != 0 {
		t.Fatalf("real access grant compiled without an admitted destination: %+v", res.Rules)
	}

	allowed := append(virtualOnly, netip.MustParsePrefix("192.168.1.10/32"))
	res, err = Compile("tpgw", []*proto.OverlayAclRule{rule}, clients(), allowed, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if res.AllowRules != 1 {
		t.Fatalf("allow=%d, want 1: %+v", res.AllowRules, res.Rules)
	}
	want := "ip saddr 10.240.0.1/32 ip daddr 192.168.1.10/32 ip protocol tcp tcp dport { 443 } counter accept"
	if !strings.Contains(res.Rules[0].Line, want) {
		t.Fatalf("real access grant rule = %q, want substring %q", res.Rules[0].Line, want)
	}
}

func TestCompileSkipsInactive(t *testing.T) {
	now := time.Unix(1000, 0)
	rules := []*proto.OverlayAclRule{
		{DestPrefix: "10.241.0.80/32", Protocol: "any", Action: "allow", Enabled: true, NotBefore: 2000},
		{DestPrefix: "10.241.0.80/32", Protocol: "any", Action: "allow", Enabled: true, NotAfter: 1000},
		{DestPrefix: "10.241.0.80/32", Protocol: "any", Action: "allow", Enabled: false},
	}
	res, err := Compile("tpgw", rules, nil, prefixes(), now)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Rules) != 0 {
		t.Fatalf("inactive rules compiled: %+v", res.Rules)
	}
}

func TestCompileRejectsInvalid(t *testing.T) {
	cases := []*proto.OverlayAclRule{
		{DestPrefix: "", Action: "allow", Enabled: true},
		{DestPrefix: "10.241.0.80/32", Protocol: "sctp", Action: "allow", Enabled: true},
		{DestPrefix: "10.241.0.80/32", Protocol: "icmp", Ports: "8", Action: "allow", Enabled: true},
		{DestPrefix: "10.241.0.80/32", Action: "reject", Enabled: true},
	}
	for i, rule := range cases {
		if _, err := Compile("tpgw", []*proto.OverlayAclRule{rule}, nil, prefixes(), time.Now()); err == nil {
			t.Fatalf("invalid rule %d accepted", i)
		}
	}
}
