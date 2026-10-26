package gateway

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"

	proto "github.com/lanmusec/teleporter/proto"
)

func testPeerID(t *testing.T) peer.ID {
	t.Helper()
	_, pub, err := crypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pid, err := peer.IDFromPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return pid
}

func relayAddrFor(t *testing.T, relay peer.ID) string {
	t.Helper()
	return "/ip4/127.0.0.1/tcp/4001/p2p/" + relay.String()
}

func sitePrefix(real, virtual, mode string) *proto.OverlaySitePrefix {
	return &proto.OverlaySitePrefix{
		RealPrefix:    real,
		VirtualPrefix: virtual,
		Mode:          mode,
	}
}

func testPair(real, virtual string) prefixPair {
	return prefixPair{
		real:    netip.MustParsePrefix(real),
		virtual: netip.MustParsePrefix(virtual),
	}
}

func pairsOf(prefixes []sitePrefixConfig) []netip.Prefix {
	out := make([]netip.Prefix, len(prefixes))
	for i, prefix := range prefixes {
		out[i] = prefix.WirePrefix()
	}
	return out
}

func TestParseRemoteSitesFiltersUnusableSites(t *testing.T) {
	self := testPeerID(t)
	relay := testPeerID(t)
	relayAddr := relayAddrFor(t, relay)
	good := testPeerID(t)
	noCap := testPeerID(t)
	noRelay := testPeerID(t)
	virtualOnly := testPeerID(t)
	badRelay := testPeerID(t)

	sites := []*proto.OverlaySite{
		{PeerId: []byte(self), Region: "self", RelayAddrs: []string{relayAddr}, Capabilities: []string{proto.CapabilitySiteMeshV1},
			Prefixes: []*proto.OverlaySitePrefix{sitePrefix("10.9.0.0/24", "100.96.0.0/24", "real")}},
		{PeerId: []byte(good), Region: "beijing", RelayAddrs: []string{relayAddr}, Capabilities: []string{proto.CapabilitySiteMeshV1, proto.CapabilitySiteMeshVirtualV1},
			Prefixes: []*proto.OverlaySitePrefix{
				sitePrefix("10.1.0.0/24", "100.64.0.0/24", "real"),
				sitePrefix("10.8.0.0/24", "100.72.0.0/24", "virtual"),
			}},
		{PeerId: []byte(noCap), Region: "nocap", RelayAddrs: []string{relayAddr},
			Prefixes: []*proto.OverlaySitePrefix{sitePrefix("10.2.0.0/24", "100.65.0.0/24", "real")}},
		{PeerId: []byte(noRelay), Region: "norelay", Capabilities: []string{proto.CapabilitySiteMeshV1},
			Prefixes: []*proto.OverlaySitePrefix{sitePrefix("10.3.0.0/24", "100.66.0.0/24", "real")}},
		{PeerId: []byte(virtualOnly), Region: "virtual-only", RelayAddrs: []string{relayAddr}, Capabilities: []string{proto.CapabilitySiteMeshV1, proto.CapabilitySiteMeshVirtualV1},
			Prefixes: []*proto.OverlaySitePrefix{sitePrefix("10.4.0.0/24", "100.67.0.0/24", "virtual")}},
		{PeerId: []byte(badRelay), Region: "badrelay", RelayAddrs: []string{"/ip4/127.0.0.1/tcp/4001"}, Capabilities: []string{proto.CapabilitySiteMeshV1},
			Prefixes: []*proto.OverlaySitePrefix{sitePrefix("10.5.0.0/24", "100.68.0.0/24", "real")}},
	}

	configs, issues := parseRemoteSites(sites, self,
		[]netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
		[]netip.Prefix{netip.MustParsePrefix("100.128.0.0/16")}, nil)
	if len(configs) != 2 {
		t.Fatalf("configs = %+v, want two usable sites", configs)
	}
	byPeer := make(map[peer.ID]remoteSiteConfig)
	for _, cfg := range configs {
		byPeer[cfg.peerID] = cfg
	}
	cfg, ok := byPeer[good]
	if !ok || cfg.region != "beijing" {
		t.Fatalf("unexpected sites: %+v", configs)
	}
	if got := pairsOf(cfg.prefixes); !slices.Equal(got, []netip.Prefix{
		netip.MustParsePrefix("10.1.0.0/24"),
		netip.MustParsePrefix("100.72.0.0/24"),
	}) {
		t.Fatalf("wire prefixes = %v", got)
	}
	if cfg.prefixes[0].Mode != siteModeReal || cfg.prefixes[1].Mode != siteModeVirtual {
		t.Fatalf("modes = %+v", cfg.prefixes)
	}
	if len(cfg.candidates) != 1 || !strings.Contains(cfg.candidates[0].Circuit, "/p2p-circuit/p2p/"+good.String()) {
		t.Fatalf("candidates = %+v", cfg.candidates)
	}
	if virtualCfg, ok := byPeer[virtualOnly]; !ok ||
		!slices.Equal(pairsOf(virtualCfg.prefixes), []netip.Prefix{netip.MustParsePrefix("100.67.0.0/24")}) {
		t.Fatalf("virtual-only site = %+v", virtualCfg)
	}
	if len(issues) != 2 {
		t.Fatalf("issues = %+v, want invalid relay and missing relay", issues)
	}
}

func TestParseRemoteSitesAllowsNominalRealOverlap(t *testing.T) {
	self := testPeerID(t)
	relay := testPeerID(t)
	relayAddr := relayAddrFor(t, relay)
	a := testPeerID(t)
	b := testPeerID(t)
	cap := []string{proto.CapabilitySiteMeshV1, proto.CapabilitySiteMeshVirtualV1}
	sites := []*proto.OverlaySite{
		{PeerId: []byte(a), RelayAddrs: []string{relayAddr}, Capabilities: cap,
			Prefixes: []*proto.OverlaySitePrefix{{
				RealPrefix: "192.168.121.0/24", VirtualPrefix: "10.241.0.0/24",
				Mode: "virtual", ConflictGroup: "conflict-1",
			}}},
		{PeerId: []byte(b), RelayAddrs: []string{relayAddr}, Capabilities: cap,
			Prefixes: []*proto.OverlaySitePrefix{{
				RealPrefix: "192.168.121.0/24", VirtualPrefix: "10.241.1.0/24",
				Mode: "virtual", ConflictGroup: "conflict-1",
			}}},
	}
	configs, issues := parseRemoteSites(sites, self,
		[]netip.Prefix{netip.MustParsePrefix("192.168.121.0/24")}, nil, nil)
	if len(issues) != 0 {
		t.Fatalf("issues = %+v, want none", issues)
	}
	if len(configs) != 2 {
		t.Fatalf("configs = %+v, want both virtual sites", configs)
	}
	for _, cfg := range configs {
		if len(cfg.prefixes) != 1 || cfg.prefixes[0].Mode != siteModeVirtual {
			t.Fatalf("cfg = %+v", cfg)
		}
		wire := cfg.prefixes[0].WirePrefix()
		if wire != netip.MustParsePrefix("10.241.0.0/24") && wire != netip.MustParsePrefix("10.241.1.0/24") {
			t.Fatalf("wire = %s, want a unique virtual prefix", wire)
		}
	}
}

func TestParseRemoteSitesRejectsWireOverlaps(t *testing.T) {
	self := testPeerID(t)
	relay := testPeerID(t)
	relayAddr := relayAddrFor(t, relay)
	a := testPeerID(t)
	b := testPeerID(t)
	c := testPeerID(t)
	cap := []string{proto.CapabilitySiteMeshV1, proto.CapabilitySiteMeshVirtualV1}
	sites := []*proto.OverlaySite{
		{PeerId: []byte(a), RelayAddrs: []string{relayAddr}, Capabilities: cap,
			Prefixes: []*proto.OverlaySitePrefix{
				sitePrefix("10.1.0.0/16", "100.64.0.0/16", "real"),
				sitePrefix("10.3.0.0/24", "100.66.0.0/24", "real"),
			}},
		{PeerId: []byte(b), RelayAddrs: []string{relayAddr}, Capabilities: cap,
			Prefixes: []*proto.OverlaySitePrefix{sitePrefix("10.1.9.0/24", "100.64.9.0/24", "real")}},
		{PeerId: []byte(c), RelayAddrs: []string{relayAddr}, Capabilities: cap,
			Prefixes: []*proto.OverlaySitePrefix{
				sitePrefix("192.168.1.0/25", "100.67.0.0/25", "real"),
				sitePrefix("100.128.0.0/24", "100.68.0.0/24", "real"),
			}},
	}
	configs, issues := parseRemoteSites(sites, self,
		[]netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
		[]netip.Prefix{netip.MustParsePrefix("100.128.0.0/16")}, nil)
	if len(configs) != 1 || configs[0].peerID != a {
		t.Fatalf("configs = %+v, want only site a with its non-conflicting prefix", configs)
	}
	if got := pairsOf(configs[0].prefixes); len(got) != 1 || got[0] != netip.MustParsePrefix("10.3.0.0/24") {
		t.Fatalf("site a wire prefixes = %v, want 10.3.0.0/24 only", got)
	}
	if len(issues) < 4 {
		t.Fatalf("issues = %+v, want local, VIP and remote overlap diagnostics", issues)
	}
}

func TestParseRemoteSitesRejectsClientVIP(t *testing.T) {
	self := testPeerID(t)
	relay := testPeerID(t)
	relayAddr := relayAddrFor(t, relay)
	remote := testPeerID(t)
	site := &proto.OverlaySite{
		PeerId: []byte(remote), RelayAddrs: []string{relayAddr},
		Capabilities: []string{proto.CapabilitySiteMeshV1, proto.CapabilitySiteMeshVirtualV1},
		Prefixes: []*proto.OverlaySitePrefix{
			sitePrefix("10.1.0.0/24", "100.64.0.0/24", "real"),
			sitePrefix("10.2.0.0/24", "100.65.0.0/24", "real"),
		},
	}
	configs, issues := parseRemoteSites([]*proto.OverlaySite{site}, self, nil, nil,
		[]netip.Addr{netip.MustParseAddr("10.2.0.20")})
	if len(configs) != 1 || !slices.Equal(pairsOf(configs[0].prefixes),
		[]netip.Prefix{netip.MustParsePrefix("10.1.0.0/24")}) {
		t.Fatalf("configs = %+v, want only the non-conflicting prefix", configs)
	}
	if len(issues) != 1 || !strings.Contains(issues[0].reason, "client VIP") {
		t.Fatalf("issues = %+v", issues)
	}
}

func TestParseRemoteSitesDuplicatePeer(t *testing.T) {
	self := testPeerID(t)
	relay := testPeerID(t)
	relayAddr := relayAddrFor(t, relay)
	dup := testPeerID(t)
	cap := []string{proto.CapabilitySiteMeshV1, proto.CapabilitySiteMeshVirtualV1}
	sites := []*proto.OverlaySite{
		{PeerId: []byte(dup), RelayAddrs: []string{relayAddr}, Capabilities: cap,
			Prefixes: []*proto.OverlaySitePrefix{sitePrefix("10.1.0.0/24", "100.64.0.0/24", "real")}},
		{PeerId: []byte(dup), RelayAddrs: []string{relayAddr}, Capabilities: cap,
			Prefixes: []*proto.OverlaySitePrefix{sitePrefix("10.2.0.0/24", "100.65.0.0/24", "real")}},
	}
	configs, issues := parseRemoteSites(sites, self, nil, nil, nil)
	if len(configs) != 0 {
		t.Fatalf("configs = %+v, want all duplicate peer entries rejected", configs)
	}
	if len(issues) != 2 {
		t.Fatalf("issues = %+v, want one per duplicate entry", issues)
	}
}

func TestParseRemoteSitesRequiresVirtualCapability(t *testing.T) {
	self := testPeerID(t)
	relay := testPeerID(t)
	relayAddr := relayAddrFor(t, relay)
	remote := testPeerID(t)
	site := &proto.OverlaySite{
		PeerId: []byte(remote), RelayAddrs: []string{relayAddr},
		Capabilities: []string{proto.CapabilitySiteMeshV1},
		Prefixes: []*proto.OverlaySitePrefix{
			sitePrefix("10.1.0.0/24", "100.64.0.0/24", "real"),
			sitePrefix("10.2.0.0/24", "100.65.0.0/24", "virtual"),
		},
	}
	configs, issues := parseRemoteSites([]*proto.OverlaySite{site}, self, nil, nil, nil)
	if len(configs) != 1 || !slices.Equal(pairsOf(configs[0].prefixes),
		[]netip.Prefix{netip.MustParsePrefix("10.1.0.0/24")}) {
		t.Fatalf("configs = %+v, want only the real-mode prefix", configs)
	}
	if len(configs[0].prefixes) != 1 || configs[0].prefixes[0].Virtual != netip.MustParsePrefix("100.64.0.0/24") {
		t.Fatalf("prefixes = %+v, want the pairing retained", configs[0].prefixes)
	}
	if len(issues) != 1 {
		t.Fatalf("issues = %+v, want one virtual-prefix drop", issues)
	}

	site.Capabilities = append(site.Capabilities, proto.CapabilitySiteMeshVirtualV1)
	configs, issues = parseRemoteSites([]*proto.OverlaySite{site}, self, nil, nil, nil)
	if len(configs) != 1 || len(configs[0].prefixes) != 2 {
		t.Fatalf("configs = %+v, want both prefixes retained with capability", configs)
	}
	if len(issues) != 0 {
		t.Fatalf("issues = %+v, want none after adding the virtual capability", issues)
	}
}

func TestParseRemoteSitesRejectsBadPairsAndModes(t *testing.T) {
	self := testPeerID(t)
	relay := testPeerID(t)
	relayAddr := relayAddrFor(t, relay)
	remote := testPeerID(t)
	site := &proto.OverlaySite{
		PeerId: []byte(remote), RelayAddrs: []string{relayAddr},
		Capabilities: []string{proto.CapabilitySiteMeshV1, proto.CapabilitySiteMeshVirtualV1},
		Prefixes: []*proto.OverlaySitePrefix{
			sitePrefix("10.1.0.0/24", "100.64.0.0/25", "real"),
			sitePrefix("10.2.0.0/24", "100.65.0.0/24", "auto"),
			sitePrefix("10.3.0.0/24", "100.66.0.0/23", "real"),
		},
	}
	configs, issues := parseRemoteSites([]*proto.OverlaySite{site}, self, nil, nil, nil)
	if len(configs) != 0 {
		t.Fatalf("configs = %+v, want none", configs)
	}
	if len(issues) != 3 {
		t.Fatalf("issues = %+v, want mask, mode, and overlap diagnostics", issues)
	}
}

func TestParseLocalSite(t *testing.T) {
	self := testPeerID(t)
	relay := testPeerID(t)
	relayAddr := relayAddrFor(t, relay)
	pairs := []prefixPair{
		testPair("192.168.121.0/24", "10.241.0.0/24"),
		testPair("192.168.122.0/24", "10.241.1.0/24"),
	}
	sites := []*proto.OverlaySite{{
		PeerId: []byte(self), RelayAddrs: []string{relayAddr},
		Capabilities: []string{proto.CapabilitySiteMeshV1, proto.CapabilitySiteMeshVirtualV1},
		Prefixes: []*proto.OverlaySitePrefix{
			{RealPrefix: "192.168.122.0/24", VirtualPrefix: "10.241.1.0/24", Mode: "real"},
			{RealPrefix: "192.168.121.0/24", VirtualPrefix: "10.241.0.0/24", Mode: "virtual", ConflictGroup: "conflict-1"},
		},
	}}
	got, issues, ok := parseLocalSite(sites, self, pairs)
	if !ok || len(issues) != 0 {
		t.Fatalf("parseLocalSite ok=%v issues=%+v", ok, issues)
	}
	if len(got) != 2 || got[0].Real != pairs[0].real || got[0].Mode != siteModeVirtual ||
		got[0].ConflictGroup != "conflict-1" || got[1].Mode != siteModeReal {
		t.Fatalf("got %+v", got)
	}

	// Missing self isolates site mesh.
	if _, issues, ok := parseLocalSite(nil, self, pairs); ok || len(issues) != 1 {
		t.Fatalf("missing self: ok=%v issues=%+v", ok, issues)
	}

	// A mismatched virtual pair invalidates every local mode.
	bad := []*proto.OverlaySite{{
		PeerId:       []byte(self),
		Capabilities: []string{proto.CapabilitySiteMeshV1, proto.CapabilitySiteMeshVirtualV1},
		Prefixes: []*proto.OverlaySitePrefix{
			{RealPrefix: "192.168.121.0/24", VirtualPrefix: "10.241.9.0/24", Mode: "virtual"},
			{RealPrefix: "192.168.122.0/24", VirtualPrefix: "10.241.1.0/24", Mode: "real"},
		},
	}}
	if _, issues, ok := parseLocalSite(bad, self, pairs); ok || len(issues) == 0 {
		t.Fatalf("mismatched pair: ok=%v issues=%+v", ok, issues)
	}

	// A partial self table invalidates every local mode.
	partial := []*proto.OverlaySite{{
		PeerId:       []byte(self),
		Capabilities: []string{proto.CapabilitySiteMeshV1, proto.CapabilitySiteMeshVirtualV1},
		Prefixes: []*proto.OverlaySitePrefix{
			{RealPrefix: "192.168.121.0/24", VirtualPrefix: "10.241.0.0/24", Mode: "virtual"},
		},
	}}
	if _, issues, ok := parseLocalSite(partial, self, pairs); ok || len(issues) == 0 {
		t.Fatalf("partial self: ok=%v issues=%+v", ok, issues)
	}

	// Virtual mode without the virtual capability invalidates local modes.
	noCap := []*proto.OverlaySite{{
		PeerId:       []byte(self),
		Capabilities: []string{proto.CapabilitySiteMeshV1},
		Prefixes: []*proto.OverlaySitePrefix{
			{RealPrefix: "192.168.121.0/24", VirtualPrefix: "10.241.0.0/24", Mode: "virtual"},
			{RealPrefix: "192.168.122.0/24", VirtualPrefix: "10.241.1.0/24", Mode: "real"},
		},
	}}
	if _, issues, ok := parseLocalSite(noCap, self, pairs); ok || len(issues) == 0 {
		t.Fatalf("no virtual capability: ok=%v issues=%+v", ok, issues)
	}

	// Invalid modes invalidate local modes.
	badMode := []*proto.OverlaySite{{
		PeerId:       []byte(self),
		Capabilities: []string{proto.CapabilitySiteMeshV1, proto.CapabilitySiteMeshVirtualV1},
		Prefixes: []*proto.OverlaySitePrefix{
			{RealPrefix: "192.168.121.0/24", VirtualPrefix: "10.241.0.0/24", Mode: "auto"},
			{RealPrefix: "192.168.122.0/24", VirtualPrefix: "10.241.1.0/24", Mode: "real"},
		},
	}}
	if _, issues, ok := parseLocalSite(badMode, self, pairs); ok || len(issues) == 0 {
		t.Fatalf("bad mode: ok=%v issues=%+v", ok, issues)
	}

	// A self entry without site-mesh-v1 cannot anchor the local modes.
	missingCap := []*proto.OverlaySite{{
		PeerId: []byte(self),
		Prefixes: []*proto.OverlaySitePrefix{
			{RealPrefix: "192.168.121.0/24", VirtualPrefix: "10.241.0.0/24", Mode: "real"},
			{RealPrefix: "192.168.122.0/24", VirtualPrefix: "10.241.1.0/24", Mode: "real"},
		},
	}}
	if _, issues, ok := parseLocalSite(missingCap, self, pairs); ok || len(issues) == 0 {
		t.Fatalf("missing capability: ok=%v issues=%+v", ok, issues)
	}

	// Duplicate self entries are rejected instead of picking one.
	duplicate := append(append([]*proto.OverlaySite(nil), sites...), sites[0])
	if _, issues, ok := parseLocalSite(duplicate, self, pairs); ok || len(issues) == 0 {
		t.Fatalf("duplicate self: ok=%v issues=%+v", ok, issues)
	}
}

func TestSameSiteConfigIncludesPairsAndModes(t *testing.T) {
	pid := testPeerID(t)
	base := remoteSiteConfig{
		peerID: pid,
		prefixes: []sitePrefixConfig{{
			Real: netip.MustParsePrefix("10.1.0.0/24"), Virtual: netip.MustParsePrefix("100.64.0.0/24"),
			Mode: siteModeReal,
		}},
	}
	if !sameSiteConfig(base, base) {
		t.Fatal("identical configs must compare equal")
	}
	changedMode := base
	changedMode.prefixes = []sitePrefixConfig{{
		Real: base.prefixes[0].Real, Virtual: base.prefixes[0].Virtual,
		Mode: siteModeVirtual, ConflictGroup: "conflict-1",
	}}
	if sameSiteConfig(base, changedMode) {
		t.Fatal("mode and group changes must force a site rebuild")
	}
	changedVirtual := base
	changedVirtual.prefixes = []sitePrefixConfig{{
		Real: base.prefixes[0].Real, Virtual: netip.MustParsePrefix("100.65.0.0/24"),
		Mode: siteModeReal,
	}}
	if sameSiteConfig(base, changedVirtual) {
		t.Fatal("pair changes must force a site rebuild")
	}
}

func TestSnapshotKeyIncludesLocalAndRemoteModes(t *testing.T) {
	pid := testPeerID(t)
	local := []sitePrefixConfig{{
		Real: netip.MustParsePrefix("192.168.121.0/24"), Virtual: netip.MustParsePrefix("10.241.0.0/24"),
		Mode: siteModeReal,
	}}
	sites := []remoteSiteConfig{{
		peerID: pid,
		prefixes: []sitePrefixConfig{{
			Real: netip.MustParsePrefix("192.168.122.0/24"), Virtual: netip.MustParsePrefix("10.241.1.0/24"),
			Mode: siteModeReal,
		}},
	}}
	base := snapshotKey(nil, nil, nil, nil, local, sites, nil)
	changedLocal := append([]sitePrefixConfig(nil), local...)
	changedLocal[0].Mode = siteModeVirtual
	changedLocal[0].ConflictGroup = "conflict-1"
	if snapshotKey(nil, nil, nil, nil, changedLocal, sites, nil) == base {
		t.Fatal("local mode change must change the apply key")
	}
	changedRemote := []remoteSiteConfig{{
		peerID: pid,
		prefixes: []sitePrefixConfig{{
			Real: sites[0].prefixes[0].Real, Virtual: sites[0].prefixes[0].Virtual,
			Mode: siteModeVirtual, ConflictGroup: "conflict-1",
		}},
	}}
	if snapshotKey(nil, nil, nil, nil, local, changedRemote, nil) == base {
		t.Fatal("remote mode change must change the apply key")
	}
}

func TestGatewayCapabilitiesRequireVirtualPreflight(t *testing.T) {
	g := &Gateway{cfg: &Config{}}
	if got := g.capabilities(); !slices.Equal(got, []string{proto.CapabilityAccessGrantRealV1}) {
		t.Fatalf("capabilities = %v", got)
	}
	g.cfg.SiteMesh.Enabled = true
	got := g.capabilities()
	if !slices.Contains(got, proto.CapabilitySiteMeshV1) ||
		slices.Contains(got, proto.CapabilitySiteMeshVirtualV1) {
		t.Fatalf("capabilities without preflight = %v", got)
	}
	g.siteMeshVirtual = true
	got = g.capabilities()
	if !slices.Contains(got, proto.CapabilitySiteMeshVirtualV1) {
		t.Fatalf("capabilities after preflight = %v", got)
	}
}

func TestReservedForPrefix(t *testing.T) {
	prefixes := []netip.Prefix{
		netip.MustParsePrefix("192.168.1.0/24"),
		netip.MustParsePrefix("10.2.0.0/30"),
	}
	if !reservedForPrefix(prefixes, netip.MustParseAddr("192.168.1.0")) {
		t.Fatal("network address should be reserved")
	}
	if !reservedForPrefix(prefixes, netip.MustParseAddr("192.168.1.255")) {
		t.Fatal("directed broadcast should be reserved")
	}
	if !reservedForPrefix(prefixes, netip.MustParseAddr("10.2.0.0")) {
		t.Fatal("/30 network address should be reserved")
	}
	if !reservedForPrefix(prefixes, netip.MustParseAddr("10.2.0.3")) {
		t.Fatal("/30 broadcast should be reserved")
	}
	if reservedForPrefix(prefixes, netip.MustParseAddr("192.168.1.10")) {
		t.Fatal("host address must not be reserved")
	}
	if reservedForPrefix(prefixes, netip.MustParseAddr("10.9.9.9")) {
		t.Fatal("address outside prefixes must not be reserved")
	}
}

func ipv4Packet(t *testing.T, src, dst string) []byte {
	t.Helper()
	srcAddr := netip.MustParseAddr(src).As4()
	dstAddr := netip.MustParseAddr(dst).As4()
	packet := make([]byte, 20)
	packet[0] = 0x45
	packet[9] = 17
	binary.BigEndian.PutUint16(packet[2:4], uint16(len(packet)))
	copy(packet[12:16], srcAddr[:])
	copy(packet[16:20], dstAddr[:])
	return packet
}

func testSiteManager(t *testing.T, local []sitePrefixConfig, remote remoteSiteConfig) (*siteManager, *remoteSite) {
	t.Helper()
	m := &siteManager{
		metrics: newGatewayMetrics(),
		mtu:     1400,
		local:   local,
		sites:   make(map[peer.ID]*remoteSite),
	}
	site := &remoteSite{mgr: m, cfg: remote, queue: make(chan []byte, 4)}
	m.sites[remote.peerID] = site
	for _, prefix := range remote.prefixes {
		m.routes = append(m.routes, siteRoute{prefix: prefix.WirePrefix(), mode: prefix.Mode, site: site})
	}
	return m, site
}

func TestInboundEndpointModeCombinations(t *testing.T) {
	remoteReal := remoteSiteConfig{
		peerID: testPeerID(t),
		prefixes: []sitePrefixConfig{{
			Real: netip.MustParsePrefix("10.5.0.0/24"), Virtual: netip.MustParsePrefix("100.70.0.0/24"),
			Mode: siteModeReal,
		}},
	}
	remoteVirtual := remoteSiteConfig{
		peerID: testPeerID(t),
		prefixes: []sitePrefixConfig{{
			Real: netip.MustParsePrefix("192.168.121.0/24"), Virtual: netip.MustParsePrefix("10.241.0.0/24"),
			Mode: siteModeVirtual,
		}},
	}
	localReal := []sitePrefixConfig{{
		Real: netip.MustParsePrefix("192.168.122.0/24"), Virtual: netip.MustParsePrefix("10.241.1.0/24"),
		Mode: siteModeReal,
	}}
	localVirtual := []sitePrefixConfig{{
		Real: netip.MustParsePrefix("192.168.122.0/24"), Virtual: netip.MustParsePrefix("10.241.1.0/24"),
		Mode: siteModeVirtual,
	}}
	cases := []struct {
		name   string
		cfg    remoteSiteConfig
		local  []sitePrefixConfig
		src    string
		dst    string
		reason string
	}{
		{
			name: "real-real", cfg: remoteReal, local: localReal,
			src: "10.5.0.20", dst: "192.168.122.10",
		},
		{
			name: "real-virtual", cfg: remoteReal, local: localVirtual,
			src: "10.5.0.20", dst: "10.241.1.10",
		},
		{
			name: "virtual-real", cfg: remoteVirtual, local: localReal,
			src: "10.241.0.20", dst: "192.168.122.10",
		},
		{
			name: "virtual-virtual", cfg: remoteVirtual, local: localVirtual,
			src: "10.241.0.20", dst: "10.241.1.10",
		},
		{
			name: "virtual source mismatch", cfg: remoteVirtual, local: localVirtual,
			src: "192.168.121.20", dst: "10.241.1.10", reason: "inbound_mode_mismatch",
		},
		{
			name: "virtual destination mismatch", cfg: remoteVirtual, local: localVirtual,
			src: "10.241.0.20", dst: "192.168.122.10", reason: "inbound_mode_mismatch",
		},
		{
			name: "spoofed source", cfg: remoteVirtual, local: localVirtual,
			src: "10.9.9.9", dst: "10.241.1.10", reason: "inbound_source_spoof",
		},
		{
			name: "cross-site destination", cfg: remoteVirtual, local: localVirtual,
			src: "10.241.0.20", dst: "10.9.9.9", reason: "inbound_destination_not_local",
		},
		{
			name: "reserved source", cfg: remoteVirtual, local: localVirtual,
			src: "10.241.0.0", dst: "10.241.1.10", reason: "inbound_reserved_address",
		},
		{
			name: "reserved destination", cfg: remoteVirtual, local: localVirtual,
			src: "10.241.0.20", dst: "10.241.1.255", reason: "inbound_reserved_address",
		},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			packet := ipv4Packet(t, tt.src, tt.dst)
			if got := inboundDropReason(tt.cfg, tt.local, packet, 1400); got != tt.reason {
				t.Fatalf("reason = %q, want %q", got, tt.reason)
			}
		})
	}
}

func TestInboundFragmentAndSize(t *testing.T) {
	cfg := remoteSiteConfig{
		peerID: testPeerID(t),
		prefixes: []sitePrefixConfig{{
			Real: netip.MustParsePrefix("10.5.0.0/24"), Virtual: netip.MustParsePrefix("100.70.0.0/24"),
			Mode: siteModeReal,
		}},
	}
	local := []sitePrefixConfig{{
		Real: netip.MustParsePrefix("192.168.122.0/24"), Virtual: netip.MustParsePrefix("10.241.1.0/24"),
		Mode: siteModeReal,
	}}
	fragment := ipv4Packet(t, "10.5.0.20", "192.168.122.10")
	fragment[6] = 0x20
	if got := inboundDropReason(cfg, local, fragment, 1400); got != "inbound_fragment" {
		t.Fatalf("fragment reason = %q", got)
	}
	big := append(ipv4Packet(t, "10.5.0.20", "192.168.122.10"), make([]byte, 1401)...)
	binary.BigEndian.PutUint16(big[2:4], uint16(len(big)))
	if got := inboundDropReason(cfg, local, big, 1400); got != "inbound_oversized" {
		t.Fatalf("oversized reason = %q", got)
	}
}

func TestOutboundEndpointModes(t *testing.T) {
	remote := remoteSiteConfig{
		peerID: testPeerID(t),
		prefixes: []sitePrefixConfig{
			{
				Real: netip.MustParsePrefix("10.5.0.0/24"), Virtual: netip.MustParsePrefix("100.70.0.0/24"),
				Mode: siteModeReal,
			},
			{
				Real: netip.MustParsePrefix("192.168.130.0/24"), Virtual: netip.MustParsePrefix("10.242.0.0/24"),
				Mode: siteModeVirtual,
			},
		},
	}
	localVirtual := []sitePrefixConfig{{
		Real: netip.MustParsePrefix("192.168.121.0/24"), Virtual: netip.MustParsePrefix("10.241.0.0/24"),
		Mode: siteModeVirtual,
	}}
	localReal := []sitePrefixConfig{{
		Real: netip.MustParsePrefix("192.168.121.0/24"), Virtual: netip.MustParsePrefix("10.241.0.0/24"),
		Mode: siteModeReal,
	}}
	cases := []struct {
		name    string
		local   []sitePrefixConfig
		src     string
		dst     string
		reason  string
		handled bool
	}{
		{
			name: "virtual source to remote real", local: localVirtual,
			src: "10.241.0.10", dst: "10.5.0.20", handled: true,
		},
		{
			name: "virtual source to remote virtual", local: localVirtual,
			src: "10.241.0.10", dst: "10.242.0.20", handled: true,
		},
		{
			name: "real source to remote virtual", local: localReal,
			src: "192.168.121.10", dst: "10.242.0.20", handled: true,
		},
		{
			name: "untranslated virtual-mode source", local: localVirtual,
			src: "192.168.121.10", dst: "10.5.0.20", reason: "outbound_mode_mismatch", handled: true,
		},
		{
			name: "unexpected virtual source in real mode", local: localReal,
			src: "10.241.0.10", dst: "10.5.0.20", reason: "outbound_mode_mismatch", handled: true,
		},
		{
			name: "unknown source", local: localVirtual,
			src: "10.9.9.9", dst: "10.5.0.20", reason: "outbound_source_not_local", handled: true,
		},
		{
			name: "unknown destination is not a site packet", local: localVirtual,
			src: "10.241.0.10", dst: "100.64.0.10", handled: false,
		},
		{
			name: "reserved source", local: localVirtual,
			src: "10.241.0.0", dst: "10.5.0.20", reason: "outbound_reserved_address", handled: true,
		},
		{
			name: "reserved destination", local: localVirtual,
			src: "10.241.0.10", dst: "10.5.0.255", reason: "outbound_reserved_address", handled: true,
		},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			m, _ := testSiteManager(t, tt.local, remote)
			decision := m.classifyOutbound(ipv4Packet(t, tt.src, tt.dst))
			if decision.reason != tt.reason || decision.handled != tt.handled {
				t.Fatalf("decision = %+v, want reason=%q handled=%v",
					decision, tt.reason, tt.handled)
			}
			if tt.handled && decision.site == nil {
				t.Fatalf("handled decision has no site: %+v", decision)
			}
		})
	}
}

func TestOutboundFragmentMalformedAndSize(t *testing.T) {
	remote := remoteSiteConfig{
		peerID: testPeerID(t),
		prefixes: []sitePrefixConfig{{
			Real: netip.MustParsePrefix("10.5.0.0/24"), Virtual: netip.MustParsePrefix("100.70.0.0/24"),
			Mode: siteModeReal,
		}},
	}
	local := []sitePrefixConfig{{
		Real: netip.MustParsePrefix("192.168.121.0/24"), Virtual: netip.MustParsePrefix("10.241.0.0/24"),
		Mode: siteModeReal,
	}}
	m, _ := testSiteManager(t, local, remote)

	fragment := ipv4Packet(t, "192.168.121.10", "10.5.0.20")
	fragment[6] = 0x20
	if got := m.classifyOutbound(fragment); got.reason != "outbound_fragment" || !got.handled {
		t.Fatalf("fragment decision = %+v", got)
	}

	malformed := ipv4Packet(t, "192.168.121.10", "10.5.0.20")
	malformed[2] = 0
	malformed[3] = 21
	if got := m.classifyOutbound(malformed); got.reason != "outbound_malformed" || !got.handled {
		t.Fatalf("malformed decision = %+v", got)
	}

	big := append(ipv4Packet(t, "192.168.121.10", "10.5.0.20"), make([]byte, 1401)...)
	binary.BigEndian.PutUint16(big[2:4], uint16(len(big)))
	if got := m.classifyOutbound(big); got.reason != "outbound_oversized" || !got.handled {
		t.Fatalf("oversized decision = %+v", got)
	}
}

func TestSetSitesSwitchesWireRouteAtomically(t *testing.T) {
	local := []sitePrefixConfig{{
		Real: netip.MustParsePrefix("192.168.121.0/24"), Virtual: netip.MustParsePrefix("10.241.0.0/24"),
		Mode: siteModeVirtual,
	}}
	pid := testPeerID(t)
	remote := remoteSiteConfig{
		peerID: pid,
		prefixes: []sitePrefixConfig{{
			Real: netip.MustParsePrefix("192.168.121.0/24"), Virtual: netip.MustParsePrefix("10.241.1.0/24"),
			Mode: siteModeVirtual,
		}},
	}
	// SetSites starts a dialer; use a canceled manager context so it exits
	// immediately while the route table update is still observable.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	m := newSiteManager(ctx, slog.Default(), newGatewayMetrics(), nil, nil,
		SiteMeshConfig{QueueSize: 4}, testPeerID(t), 1400, nil)
	m.SetSites(local, []remoteSiteConfig{remote})
	if len(m.routes) != 1 || m.routes[0].prefix != netip.MustParsePrefix("10.241.1.0/24") ||
		m.routes[0].mode != siteModeVirtual {
		t.Fatalf("routes = %+v", m.routes)
	}
	if m.local[0].Mode != siteModeVirtual {
		t.Fatalf("local = %+v", m.local)
	}
	m.Close()
}

func TestRouteTUNDropsInvalidPackets(t *testing.T) {
	remote := remoteSiteConfig{
		peerID: testPeerID(t),
		prefixes: []sitePrefixConfig{{
			Real: netip.MustParsePrefix("10.5.0.0/24"), Virtual: netip.MustParsePrefix("100.70.0.0/24"),
			Mode: siteModeReal,
		}},
	}
	local := []sitePrefixConfig{{
		Real: netip.MustParsePrefix("192.168.121.0/24"), Virtual: netip.MustParsePrefix("10.241.0.0/24"),
		Mode: siteModeVirtual,
	}}
	m, _ := testSiteManager(t, local, remote)

	// A source that was not translated into virtual mode is consumed and
	// dropped; it must not be passed to the site stream.
	if !m.RouteTUN(ipv4Packet(t, "192.168.121.10", "10.5.0.20")) {
		t.Fatal("site destination must be handled")
	}
	if got := metricValue(t, m.metrics, "tgateway_site_drops_total", map[string]string{"reason": "outbound_mode_mismatch"}); got != 1 {
		t.Fatalf("outbound_mode_mismatch = %v, want 1", got)
	}
	if got := metricValue(t, m.metrics, "tgateway_site_drops_total", map[string]string{"reason": "site_disconnected"}); got != 0 {
		t.Fatalf("invalid packet reached the site stream (site_disconnected = %v)", got)
	}

	// A valid virtual source is counted as a virtual translation before the
	// stream send is attempted.
	if !m.RouteTUN(ipv4Packet(t, "10.241.0.10", "10.5.0.20")) {
		t.Fatal("virtual site destination must be handled")
	}
	if got := metricValue(t, m.metrics, "tgateway_site_virtual_packets_out_total", nil); got != 1 {
		t.Fatalf("virtual packets out = %v, want 1", got)
	}
}

func TestInboundUsesVirtual(t *testing.T) {
	remoteVirtual := remoteSiteConfig{
		peerID: testPeerID(t),
		prefixes: []sitePrefixConfig{{
			Real: netip.MustParsePrefix("192.168.121.0/24"), Virtual: netip.MustParsePrefix("10.241.0.0/24"),
			Mode: siteModeVirtual,
		}},
	}
	localReal := []sitePrefixConfig{{
		Real: netip.MustParsePrefix("192.168.122.0/24"), Virtual: netip.MustParsePrefix("10.241.1.0/24"),
		Mode: siteModeReal,
	}}
	if !inboundUsesVirtual(remoteVirtual, localReal, ipv4Packet(t, "10.241.0.20", "192.168.122.10")) {
		t.Fatal("virtual remote source must count as a virtual translation")
	}
	if inboundUsesVirtual(remoteVirtual, localReal, ipv4Packet(t, "192.168.121.20", "192.168.122.10")) {
		t.Fatal("real-mode packet must not count as a virtual translation")
	}
	localVirtual := []sitePrefixConfig{{
		Real: netip.MustParsePrefix("192.168.122.0/24"), Virtual: netip.MustParsePrefix("10.241.1.0/24"),
		Mode: siteModeVirtual,
	}}
	if !inboundUsesVirtual(remoteSiteConfig{}, localVirtual, ipv4Packet(t, "10.5.0.20", "10.241.1.10")) {
		t.Fatal("virtual local destination must count as a virtual translation")
	}
}

func TestSitePrefixMetricCounts(t *testing.T) {
	m := newGatewayMetrics()
	local := []sitePrefixConfig{
		{Mode: siteModeVirtual},
		{Mode: siteModeReal},
	}
	sites := []remoteSiteConfig{
		{prefixes: []sitePrefixConfig{{Mode: siteModeReal}}},
		{prefixes: []sitePrefixConfig{{Mode: siteModeVirtual}, {Mode: siteModeVirtual}}},
	}
	m.setSitePrefixCounts(local, sites)
	want := map[[2]string]float64{
		{"local", "real"}:     1,
		{"local", "virtual"}:  1,
		{"remote", "real"}:    1,
		{"remote", "virtual"}: 2,
	}
	for labels, value := range want {
		if got := metricValue(t, m, "tgateway_site_prefixes", map[string]string{
			"side": labels[0], "mode": labels[1],
		}); got != value {
			t.Fatalf("site_prefixes%s = %v, want %v", labels, got, value)
		}
	}
}

func metricValue(t *testing.T, m *gatewayMetrics, name string, labels map[string]string) float64 {
	t.Helper()
	families, err := m.registry.Gather()
	if err != nil {
		t.Fatalf("gather metrics: %v", err)
	}
	for _, family := range families {
		if family.GetName() != name {
			continue
		}
		for _, metric := range family.GetMetric() {
			matches := true
			for key, value := range labels {
				found := false
				for _, pair := range metric.GetLabel() {
					if pair.GetName() == key && pair.GetValue() == value {
						found = true
						break
					}
				}
				if !found {
					matches = false
					break
				}
			}
			if !matches {
				continue
			}
			if metric.GetCounter() != nil {
				return metric.GetCounter().GetValue()
			}
			if metric.GetGauge() != nil {
				return metric.GetGauge().GetValue()
			}
		}
	}
	return 0
}
