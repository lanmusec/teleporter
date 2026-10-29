package datapath

import (
	"net/netip"
	"strings"
	"testing"
)

func testPrefixes() ([]prefixMapping, []LocalPrefix, []sitePlan) {
	pairs := []prefixMapping{
		{real: netip.MustParsePrefix("192.168.121.0/24"), virtual: netip.MustParsePrefix("10.241.0.0/24")},
		{real: netip.MustParsePrefix("192.168.122.0/24"), virtual: netip.MustParsePrefix("10.241.1.0/24")},
	}
	local := []LocalPrefix{
		{Real: pairs[0].real, Virtual: pairs[0].virtual, Mode: SiteModeVirtual},
		{Real: pairs[1].real, Virtual: pairs[1].virtual, Mode: SiteModeReal},
	}
	sites := []sitePlan{
		{peerID: "real-site", prefix: netip.MustParsePrefix("10.5.0.0/24"), mode: SiteModeReal},
		{peerID: "virtual-site", prefix: netip.MustParsePrefix("10.241.2.0/24"), mode: SiteModeVirtual},
	}
	return pairs, local, sites
}

func TestRenderPolicyEndpointModes(t *testing.T) {
	pairs, local, sites := testPrefixes()
	script, err := renderPolicy(policyRender{
		table:       "tpgw",
		tunName:     "tpgw0",
		lanIface:    "lan0",
		snatAddress: "192.168.122.1",
		pairs:       pairs,
		local:       local,
		sites:       sites,
		allowedDestinations: []netip.Prefix{
			netip.MustParsePrefix("10.241.0.0/24"),
			netip.MustParsePrefix("10.241.1.0/24"),
			netip.MustParsePrefix("192.168.122.10/32"),
		},
	})
	if err != nil {
		t.Fatalf("renderPolicy: %v", err)
	}
	for _, want := range []string{
		// Only the virtual-mode local real prefix is source-NATed.
		"add element ip tpgw local_virtual_mode_real { 192.168.121.0/24 }",
		"snat ip prefix to ip saddr map { 192.168.121.0/24 : 10.241.0.0/24 }",
		// Every local virtual prefix is DNATed, including the real-mode pair,
		// because tporter access grants may still use the virtual address.
		"ip daddr { 10.241.0.0/24, 10.241.1.0/24 } counter dnat ip prefix to ip daddr map { 10.241.0.0/24 : 192.168.121.0/24, 10.241.1.0/24 : 192.168.122.0/24 }",
		"add element ip tpgw remote_real { 10.5.0.0/24 }",
		"add element ip tpgw remote_virtual { 10.241.2.0/24 }",
		"ip saddr @active_src oifname \"lan0\" counter snat to 192.168.122.1",
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("policy script missing %q:\n%s", want, script)
		}
	}
	for _, unwanted := range []string{
		"local_virtual_mode_real { 192.168.122.0/24 }",
		"192.168.122.0/24 : 10.241.1.0/24",
		"remote_real { 192.168.121.0/24 }",
		"remote_real { 10.241.2.0/24 }",
		"remote_virtual { 10.5.0.0/24 }",
		"flush set ip tpgw active_src",
		"acl_dynamic",
		"acl-default",
	} {
		if strings.Contains(script, unwanted) {
			t.Fatalf("policy script must not contain %q:\n%s", unwanted, script)
		}
	}
}

func TestRenderPolicyNoSiteModes(t *testing.T) {
	pairs, _, _ := testPrefixes()
	script, err := renderPolicy(policyRender{
		table: "tpgw", tunName: "tpgw0", lanIface: "lan0", snatAddress: "192.168.122.1",
		pairs: pairs,
	})
	if err != nil {
		t.Fatalf("renderPolicy: %v", err)
	}
	if !strings.Contains(script, "flush set ip tpgw local_virtual_mode_real\n") {
		t.Fatalf("local virtual-mode set not cleared:\n%s", script)
	}
	if strings.Contains(script, "snat ip prefix") {
		t.Fatalf("site SNAT must not be installed without local modes:\n%s", script)
	}
	if !strings.Contains(script, "dnat ip prefix") {
		t.Fatalf("tporter DNAT must remain without site modes:\n%s", script)
	}
}

func TestRenderActiveSources(t *testing.T) {
	script := renderActiveSources("tpgw", []netip.Addr{
		netip.MustParseAddr("100.64.0.11"),
		netip.MustParseAddr("::ffff:100.64.0.10"),
		netip.MustParseAddr("100.64.0.10"),
	})
	want := "flush set ip tpgw active_src\nadd element ip tpgw active_src { 100.64.0.10, 100.64.0.11 }\n"
	if script != want {
		t.Fatalf("renderActiveSources = %q, want %q", script, want)
	}
	if got := renderActiveSources("tpgw", nil); got != "flush set ip tpgw active_src\n" {
		t.Fatalf("empty renderActiveSources = %q", got)
	}
}

func TestRenderBaseEndpointModeRules(t *testing.T) {
	script := renderBase("tpgw", "tpgw0", "lan0", 1400)
	for _, want := range []string{
		"ip daddr @local_virtual counter accept",
		"ip saddr @remote_real jump site_acl",
		"ip saddr @remote_virtual jump site_acl",
		"ip saddr @active_src ip daddr @local_real counter accept comment \"tporter-inbound\"",
		"ip saddr @remote_real ip daddr @local_real counter accept comment \"site-inbound-real\"",
		"ip saddr @remote_virtual ip daddr @local_real counter accept comment \"site-inbound-virtual\"",
		"ip saddr @local_real ip daddr @remote_real counter accept comment \"site-outbound-real\"",
		"ip saddr @local_real ip daddr @remote_virtual counter accept comment \"site-outbound-virtual\"",
		"deny-tun-to-lan",
		"deny-new-inbound",
		"tcp option maxseg size set 1360",
		`iifname "tpgw0" ip saddr @active_src ip daddr != @allowed_dst counter drop comment "deny-unmapped-dst"`,
		`iifname "tpgw0" ip saddr @active_src accept`,
		`iifname "tpgw0" ip saddr @remote_real jump site_acl`,
		`iifname "tpgw0" ip saddr @remote_virtual jump site_acl`,
		`iifname "tpgw0" counter drop comment "deny-unbound-src"`,
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("base script missing %q:\n%s", want, script)
		}
	}
	if strings.Contains(script, "acl_dynamic") || strings.Contains(script, "acl-default") {
		t.Fatalf("base script still contains the dynamic ACL chain:\n%s", script)
	}
}
