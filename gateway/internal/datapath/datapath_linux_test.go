//go:build linux

package datapath

import (
	"context"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestPrefixNATProbeScript(t *testing.T) {
	script := prefixNATProbeScript("tpgw_prefixnat_test")
	for _, want := range []string{
		"table ip tpgw_prefixnat_test {",
		"hook postrouting priority srcnat",
		"hook prerouting priority dstnat",
		"snat ip prefix to ip saddr map { 192.0.2.0/24 : 198.51.100.0/24 }",
		"dnat ip prefix to ip daddr map { 198.51.100.0/24 : 192.0.2.0/24 }",
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("probe script missing %q:\n%s", want, script)
		}
	}
}

func TestPreflightPrefixNATIntegration(t *testing.T) {
	if os.Getenv("TGATEWAY_NFT_PREFLIGHT_TEST") != "1" {
		t.Skip("set TGATEWAY_NFT_PREFLIGHT_TEST=1 to run root nft integration")
	}
	if os.Geteuid() != 0 {
		t.Skip("requires root")
	}
	if _, err := exec.LookPath("nft"); err != nil {
		t.Skip("nft is not installed")
	}
	if err := PreflightPrefixNAT(context.Background()); err != nil {
		t.Fatalf("PreflightPrefixNAT: %v", err)
	}
	probe := defaultTable + "_pfxnat_probe"
	if out, err := exec.Command("nft", "list", "table", "ip", probe).CombinedOutput(); err == nil {
		t.Fatalf("probe table %s remains after preflight: %s", probe, out)
	}
}

// TestRenderPolicyNftIntegration installs the generated base and policy tables
// into the running kernel and verifies that an endpoint-mode switch replaces
// the old SNAT/DNAT rules instead of leaving both paths installed.
func TestRenderPolicyNftIntegration(t *testing.T) {
	if os.Getenv("TGATEWAY_DATAPATH_NFT_TEST") != "1" {
		t.Skip("set TGATEWAY_DATAPATH_NFT_TEST=1 to run root nft integration")
	}
	if os.Geteuid() != 0 {
		t.Skip("requires root")
	}
	if _, err := exec.LookPath("nft"); err != nil {
		t.Skip("nft is not installed")
	}
	ctx := context.Background()
	table := "tpgw_d2_nft_test"
	_, _ = exec.CommandContext(ctx, "nft", "delete", "table", "ip", table).CombinedOutput()
	defer exec.CommandContext(ctx, "nft", "delete", "table", "ip", table).Run() //nolint:errcheck

	base := renderBase(table, "tgd2x0", "tgd2lan", 1400)
	if err := runNftCheck(ctx, base); err != nil {
		t.Fatalf("base check: %v", err)
	}
	if err := runNft(ctx, base); err != nil {
		t.Fatalf("base install: %v", err)
	}

	activeScript := renderActiveSources(table, []netip.Addr{netip.MustParseAddr("100.64.0.10")})
	if err := runNft(ctx, activeScript); err != nil {
		t.Fatalf("active sources install: %v", err)
	}

	pairs := []prefixMapping{
		{real: netip.MustParsePrefix("192.168.121.0/24"), virtual: netip.MustParsePrefix("10.241.0.0/24")},
		{real: netip.MustParsePrefix("192.168.122.0/24"), virtual: netip.MustParsePrefix("10.241.1.0/24")},
	}
	render := func(local []LocalPrefix, sites []sitePlan) string {
		t.Helper()
		script, err := renderPolicy(policyRender{
			table:       table,
			tunName:     "tgd2x0",
			lanIface:    "tgd2lan",
			snatAddress: "192.168.122.1",
			pairs:       pairs,
			local:       local,
			sites:       sites,
			allowedDestinations: []netip.Prefix{
				pairs[0].virtual, pairs[1].virtual, netip.MustParsePrefix("192.168.122.10/32"),
			},
		})
		if err != nil {
			t.Fatalf("renderPolicy: %v", err)
		}
		if err := runNftCheck(ctx, script); err != nil {
			t.Fatalf("policy check: %v", err)
		}
		if err := runNft(ctx, script); err != nil {
			t.Fatalf("policy install: %v", err)
		}
		return script
	}

	localVirtual := []LocalPrefix{
		{Real: pairs[0].real, Virtual: pairs[0].virtual, Mode: SiteModeVirtual},
		{Real: pairs[1].real, Virtual: pairs[1].virtual, Mode: SiteModeReal},
	}
	sites := []sitePlan{
		{peerID: "real-site", prefix: netip.MustParsePrefix("10.5.0.0/24"), mode: SiteModeReal},
		{peerID: "virtual-site", prefix: netip.MustParsePrefix("10.241.2.0/24"), mode: SiteModeVirtual},
	}
	render(localVirtual, sites)

	list := func() string {
		t.Helper()
		out, err := exec.CommandContext(ctx, "nft", "-nn", "list", "table", "ip", table).CombinedOutput()
		if err != nil {
			t.Fatalf("nft list: %v: %s", err, out)
		}
		return string(out)
	}
	installed := list()
	for _, want := range []string{
		"local_virtual_mode_real",
		"192.168.121.0/24 : 10.241.0.0/24",
		"10.241.0.0/24 : 192.168.121.0/24",
		"10.241.1.0/24 : 192.168.122.0/24",
		"remote_real",
		"10.5.0.0/24",
		"remote_virtual",
		"10.241.2.0/24",
		"tgd2lan",
		"100.64.0.10",
	} {
		if !strings.Contains(installed, want) {
			t.Fatalf("installed table missing %q:\n%s", want, installed)
		}
	}
	if strings.Contains(installed, "acl_dynamic") {
		t.Fatalf("installed table still contains acl_dynamic:\n%s", installed)
	}

	// Switch the first local prefix back to real mode and make the virtual
	// remote site real. The site SNAT and the remote_virtual set must be gone
	// after one policy transaction.
	localReal := []LocalPrefix{
		{Real: pairs[0].real, Virtual: pairs[0].virtual, Mode: SiteModeReal},
		{Real: pairs[1].real, Virtual: pairs[1].virtual, Mode: SiteModeReal},
	}
	sitesReal := []sitePlan{
		{peerID: "real-site", prefix: netip.MustParsePrefix("10.5.0.0/24"), mode: SiteModeReal},
		{peerID: "virtual-site", prefix: netip.MustParsePrefix("10.5.2.0/24"), mode: SiteModeReal},
	}
	render(localReal, sitesReal)
	installed = list()
	if strings.Contains(installed, "snat ip prefix") {
		t.Fatalf("site SNAT remains after switching both prefixes to real mode:\n%s", installed)
	}
	if !strings.Contains(installed, "10.5.2.0/24") {
		t.Fatalf("switched remote route missing:\n%s", installed)
	}
	if strings.Contains(installed, "10.241.2.0/24") {
		t.Fatalf("old remote virtual prefix remains installed:\n%s", installed)
	}
	// DNAT of every local virtual prefix is retained for tporter access grants.
	if !strings.Contains(installed, "10.241.1.0/24 : 192.168.122.0/24") {
		t.Fatalf("tporter DNAT is missing after the mode switch:\n%s", installed)
	}
}
