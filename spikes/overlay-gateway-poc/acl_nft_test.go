package main

import (
	"net/netip"
	"strings"
	"testing"

	tpproto "github.com/lanmusec/teleporter/proto"
)

func TestBuildGatewayACLScript(t *testing.T) {
	target := netip.MustParseAddr("10.241.0.80")
	clients := []*tpproto.OverlayClientBinding{
		{DeviceId: 7, PeerId: []byte("peer-7"), VirtualIp: "10.240.0.1"},
		{DeviceId: 8, PeerId: []byte("peer-8"), VirtualIp: "10.240.0.2"},
	}
	rules := []*tpproto.OverlayAclRule{
		{
			DestPrefix: "10.241.0.80/32", SrcPrefix: "10.240.0.1/32",
			Protocol: "tcp", Ports: "443, 8443-8444", Action: "allow", Enabled: true,
		},
		{
			DestPrefix: "10.241.0.80/32", SrcPrefix: "10.240.0.1/32",
			Protocol: "icmp", Action: "allow", Enabled: true,
		},
		{
			DestPrefix: "10.241.0.80/32", SrcPrefix: "10.240.0.1/32",
			Protocol: "tcp", Ports: "22", Action: "deny", Enabled: true,
		},
		{
			DestPrefix: "10.241.0.80/32", DeviceIds: []uint64{8},
			Protocol: "udp", Ports: "53", Action: "allow", Enabled: true,
		},
		{
			DestPrefix: "10.241.0.80/32", DeviceIds: []uint64{9},
			Protocol: "tcp", Ports: "443", Action: "allow", Enabled: true,
		},
		{
			DestPrefix: "10.241.0.0/24", Protocol: "tcp", Ports: "4443", Action: "allow", Enabled: true,
		},
		{
			DestPrefix: "10.241.0.81/32", Protocol: "tcp", Ports: "443", Action: "allow", Enabled: true,
		},
	}
	update, err := buildGatewayACLScript("tpovl", rules, clients, []netip.Addr{target})
	if err != nil {
		t.Fatalf("buildGatewayACLScript: %v", err)
	}
	for _, want := range []string{
		"ip saddr 10.240.0.1/32 ip daddr 10.241.0.80 ip protocol tcp tcp dport { 443, 8443-8444 } counter accept comment \"acl-allow-1\"",
		"ip saddr 10.240.0.1/32 ip daddr 10.241.0.80 ip protocol icmp counter accept comment \"acl-allow-2\"",
		"ip saddr 10.240.0.1/32 ip daddr 10.241.0.80 ip protocol tcp tcp dport { 22 } counter drop comment \"acl-deny-3\"",
		"ip saddr 10.240.0.2/32 ip daddr 10.241.0.80 ip protocol udp udp dport { 53 } counter accept comment \"acl-allow-4\"",
		"ip daddr @allowed_dst counter drop comment \"acl-default\"",
		"add element ip tpovl allowed_dst { 10.241.0.80 }",
	} {
		if !strings.Contains(update.Script, want) {
			t.Fatalf("script missing %q:\n%s", want, update.Script)
		}
	}
	if strings.Contains(update.Script, "10.240.0.9") {
		t.Fatalf("offline device produced an ACL source:\n%s", update.Script)
	}
	if strings.Contains(update.Script, "10.241.0.81") {
		t.Fatalf("non-target destination produced a rule:\n%s", update.Script)
	}
	if got, want := update.Allowed, []string{"10.241.0.80"}; len(got) != len(want) || got[0] != want[0] {
		t.Fatalf("allowed = %v, want %v", got, want)
	}
	if update.DenyRules != 1 || update.AllowRules != 4 {
		t.Fatalf("rules allow=%d deny=%d, want 4/1\n%s", update.AllowRules, update.DenyRules, update.Script)
	}
	denyAt := strings.Index(update.Script, "counter drop comment \"acl-deny-3\"")
	allowAt := strings.Index(update.Script, "comment \"acl-allow-1\"")
	if denyAt < 0 || allowAt < 0 || denyAt > allowAt {
		t.Fatalf("deny rules are not emitted before allow rules:\n%s", update.Script)
	}
}

func TestBuildGatewayACLScriptDenyOnly(t *testing.T) {
	target := netip.MustParseAddr("10.241.0.80")
	update, err := buildGatewayACLScript("tpovl", []*tpproto.OverlayAclRule{
		{DestPrefix: "10.241.0.80/32", Protocol: "tcp", Ports: "22", Action: "deny", Enabled: true},
	}, nil, []netip.Addr{target})
	if err != nil {
		t.Fatalf("buildGatewayACLScript: %v", err)
	}
	if len(update.Allowed) != 0 || strings.Contains(update.Script, "add element") {
		t.Fatalf("deny rule added a destination allowlist entry:\n%s", update.Script)
	}
	if !strings.Contains(update.Script, "acl-deny-1") {
		t.Fatalf("deny rule missing:\n%s", update.Script)
	}
}

func TestBuildGatewayACLScriptInvalid(t *testing.T) {
	target := netip.MustParseAddr("10.241.0.80")
	cases := []*tpproto.OverlayAclRule{
		{DestPrefix: "10.241.0.80/32", Protocol: "icmp", Ports: "8", Action: "allow", Enabled: true},
		{DestPrefix: "10.241.0.80/32", Protocol: "sctp", Action: "allow", Enabled: true},
		{DestPrefix: "10.241.0.80/32", Action: "reject", Enabled: true},
		{DestPrefix: "", Action: "allow", Enabled: true},
	}
	for i, rule := range cases {
		if _, err := buildGatewayACLScript("tpovl", []*tpproto.OverlayAclRule{rule}, nil, []netip.Addr{target}); err == nil {
			t.Fatalf("invalid rule %d accepted", i)
		}
	}
}

func TestBuildGatewayACLScriptPriority(t *testing.T) {
	target := netip.MustParseAddr("10.241.0.80")
	update, err := buildGatewayACLScript("tpovl", []*tpproto.OverlayAclRule{
		{DestPrefix: "10.241.0.80/32", Protocol: "tcp", Ports: "22", Action: "deny", Enabled: true, Priority: 10},
		{DestPrefix: "10.241.0.80/32", Protocol: "tcp", Ports: "22", Action: "allow", Enabled: true, Priority: 20},
		{DestPrefix: "10.241.0.80/32", Protocol: "tcp", Ports: "22", Action: "deny", Enabled: true, Priority: 20},
	}, nil, []netip.Addr{target})
	if err != nil {
		t.Fatalf("buildGatewayACLScript: %v", err)
	}
	deny10 := strings.Index(update.Script, "comment \"acl-deny-1\"")
	allow20 := strings.Index(update.Script, "comment \"acl-allow-2\"")
	deny20 := strings.Index(update.Script, "comment \"acl-deny-3\"")
	if deny10 < 0 || allow20 < 0 || deny20 < 0 {
		t.Fatalf("priority rules missing:\n%s", update.Script)
	}
	if !(deny20 < allow20 && allow20 < deny10) {
		t.Fatalf("priority ordering deny20=%d allow20=%d deny10=%d:\n%s",
			deny20, allow20, deny10, update.Script)
	}
}
