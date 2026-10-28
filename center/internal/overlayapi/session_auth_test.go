package overlayapi

import (
	"bytes"
	"fmt"
	"net/netip"
	"sort"
	"testing"
	"time"

	libp2pcrypto "github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"

	"github.com/lanmusec/teleporter/center/internal/overlay"
	protocol "github.com/lanmusec/teleporter/proto"
	"github.com/lanmusec/teleporter/shared/sessionauth"
)

func mustPeer(t *testing.T) peer.ID {
	t.Helper()
	priv, _, err := libp2pcrypto.GenerateEd25519Key(nil)
	if err != nil {
		t.Fatal(err)
	}
	id, err := peer.IDFromPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func mustMapped(t *testing.T, mappings []*protocol.OverlayPrefixMapping, real string) string {
	t.Helper()
	var prefix *protocol.OverlayPrefixMapping
	for _, mapping := range mappings {
		if netip.MustParsePrefix(mapping.GetRealPrefix()).Contains(netip.MustParseAddr(real)) {
			prefix = mapping
			break
		}
	}
	if prefix == nil {
		t.Fatalf("no mapping covers %s", real)
	}
	mapped, err := overlay.MapAddr(
		netip.MustParseAddr(real),
		netip.MustParsePrefix(prefix.GetRealPrefix()),
		netip.MustParsePrefix(prefix.GetVirtualPrefix()),
	)
	if err != nil {
		t.Fatal(err)
	}
	return netip.PrefixFrom(mapped, 32).String()
}

func grantStrings(grants []*protocol.OverlaySessionGrant) []string {
	out := make([]string, 0, len(grants))
	for _, g := range grants {
		out = append(out, fmt.Sprintf("%d|%d|%s|%s|%s|%s",
			g.GetAccessGrantId(), g.GetNetworkUid(), g.GetDestPrefix(),
			g.GetProtocol(), g.GetPorts(), g.GetMode()))
	}
	sort.Strings(out)
	return out
}

func authForGateway(t *testing.T, auths []*protocol.OverlaySessionAuthorization, gateway peer.ID) *protocol.OverlaySessionAuthorization {
	t.Helper()
	for _, auth := range auths {
		if peer.ID(auth.GetGatewayPeerId()) == gateway {
			return auth
		}
	}
	t.Fatalf("no authorization for gateway %s", gateway)
	return nil
}

func mustMarshalPublic(t *testing.T, pub libp2pcrypto.PubKey) []byte {
	t.Helper()
	b, err := libp2pcrypto.MarshalPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestJoinIssuesPerGatewaySessionAuthorizations(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	c := newTestControllerWithClock(t, "10.240.0.0/16", func() time.Time { return now })
	gw1, gw2 := mustPeer(t), mustPeer(t)
	registered, err := c.RegisterGateway(gw1, &protocol.OverlayGatewayRegisterRequest{
		PeerId:               []byte(gw1),
		NetworkUid:           100,
		Region:               "site-a",
		RelayAddrs:           []string{"/ip4/127.0.0.1/udp/4002/quic-v1"},
		RealPrefixes:         []string{"192.168.31.0/24"},
		AllowedRealAddresses: []string{"192.168.31.99"},
		Capabilities:         []string{protocol.CapabilityAccessGrantRealV1},
		OverlayEnabled:       true,
	})
	if err != nil {
		t.Fatalf("register gw1: %v", err)
	}
	if !bytes.Equal(registered.GetCenterPublicKey(),
		mustMarshalPublic(t, c.signer.GetPublic())) {
		t.Fatal("register response must carry the center public key")
	}
	if _, err := c.RegisterGateway(gw2, &protocol.OverlayGatewayRegisterRequest{
		PeerId:         []byte(gw2),
		NetworkUid:     100,
		Region:         "site-b",
		RelayAddrs:     []string{"/ip4/127.0.0.1/udp/4002/quic-v1"},
		RealPrefixes:   []string{"192.168.41.0/24"},
		OverlayEnabled: true,
	}); err != nil {
		t.Fatalf("register gw2: %v", err)
	}
	if _, _, err := c.ReplaceNetworkAccessGrants(100, []AccessGrantSpec{
		{
			Name: "user7-nas", RealPrefix: "192.168.31.10/32", GatewayPeerID: gw1.String(),
			AllowedUserIDs: []uint64{7}, Enabled: true,
			Permissions: []AccessGrantPermission{{Protocol: "tcp", Ports: "443"}, {Protocol: "icmp"}},
		},
		{
			Name: "user8-nas", RealPrefix: "192.168.31.20/32", GatewayPeerID: gw1.String(),
			AllowedUserIDs: []uint64{8}, Enabled: true,
			Permissions: []AccessGrantPermission{{Protocol: "tcp", Ports: "443"}, {Protocol: "icmp"}},
		},
		{
			Name: "disabled", RealPrefix: "192.168.31.30/32", GatewayPeerID: gw1.String(),
			AllowedUserIDs: []uint64{7}, Enabled: false,
			Permissions: []AccessGrantPermission{{Protocol: "tcp", Ports: "443"}},
		},
	}); err != nil {
		t.Fatalf("ReplaceNetworkAccessGrants: %v", err)
	}

	device := mustPeer(t)
	join, oerr := c.Join(Identity{DeviceID: 11, UserID: 7, PeerID: device, Networks: []uint64{100}},
		&protocol.OverlayJoinRequest{Networks: []uint64{100}})
	if oerr != nil {
		t.Fatalf("Join: %v", oerr)
	}
	if len(join.GetSessionTag()) != sessionauth.TagSize || len(join.GetSessionAuthorizations()) != 2 {
		t.Fatalf("join session = %d/%d", len(join.GetSessionTag()), len(join.GetSessionAuthorizations()))
	}
	pub := c.signer.GetPublic()
	for _, gateway := range []peer.ID{gw1, gw2} {
		auth := authForGateway(t, join.GetSessionAuthorizations(), gateway)
		verified, err := sessionauth.Verify(pub, auth, now, device, gateway)
		if err != nil {
			t.Fatalf("verify %s: %v", gateway, err)
		}
		if verified.UserID != 7 || verified.DeviceID != 11 || verified.PolicyRevision != c.Revision() {
			t.Fatalf("verified gateway %s = %+v", gateway, verified)
		}
		if !bytes.Equal(verified.Tag[:], join.GetSessionTag()) {
			t.Fatalf("gateway %s tag mismatch", gateway)
		}
	}

	v10 := mustMapped(t, registered.GetPrefixes(), "192.168.31.10")
	v20 := mustMapped(t, registered.GetPrefixes(), "192.168.31.20")
	v30 := mustMapped(t, registered.GetPrefixes(), "192.168.31.30")
	v99 := mustMapped(t, registered.GetPrefixes(), "192.168.31.99")
	wantUser7 := []string{
		"0|100|" + v99 + "|any|any|virtual",
		"1|100|" + v10 + "|tcp|443|virtual",
		"1|100|192.168.31.10/32|tcp|443|real",
		"1|100|" + v10 + "|icmp|any|virtual",
		"1|100|192.168.31.10/32|icmp|any|real",
	}
	gotUser7 := grantStrings(authForGateway(t, join.GetSessionAuthorizations(), gw1).GetGrants())
	sort.Strings(wantUser7)
	if fmt.Sprint(gotUser7) != fmt.Sprint(wantUser7) {
		t.Fatalf("user7 grants = %v, want %v", gotUser7, wantUser7)
	}
	if grants := authForGateway(t, join.GetSessionAuthorizations(), gw2).GetGrants(); len(grants) != 0 {
		t.Fatalf("gw2 grants = %v, want none", grants)
	}
	for _, line := range gotUser7 {
		if bytes.Contains([]byte(line), []byte(v30)) {
			t.Fatalf("disabled grant leaked into %v", gotUser7)
		}
	}
	if got, want := authForGateway(t, join.GetSessionAuthorizations(), gw1).GetExpiresAt(),
		now.Add(sessionauth.TTL(10*time.Second)).Unix(); got != want {
		t.Fatalf("expires_at = %d, want %d", got, want)
	}

	join8, oerr := c.Join(Identity{DeviceID: 11, UserID: 8, PeerID: device, Networks: []uint64{100}},
		&protocol.OverlayJoinRequest{Networks: []uint64{100}})
	if oerr != nil {
		t.Fatalf("Join user8: %v", oerr)
	}
	if bytes.Equal(join.GetSessionTag(), join8.GetSessionTag()) {
		t.Fatal("user switch must mint a new tag")
	}
	wantUser8 := []string{
		"0|100|" + v99 + "|any|any|virtual",
		"2|100|" + v20 + "|tcp|443|virtual",
		"2|100|192.168.31.20/32|tcp|443|real",
		"2|100|" + v20 + "|icmp|any|virtual",
		"2|100|192.168.31.20/32|icmp|any|real",
	}
	gotUser8 := grantStrings(authForGateway(t, join8.GetSessionAuthorizations(), gw1).GetGrants())
	sort.Strings(wantUser8)
	if fmt.Sprint(gotUser8) != fmt.Sprint(wantUser8) {
		t.Fatalf("user8 grants = %v, want %v", gotUser8, wantUser8)
	}
	for _, line := range gotUser8 {
		if bytes.Contains([]byte(line), []byte(v10)) || bytes.Contains([]byte(line), []byte(v30)) {
			t.Fatalf("other user's grant leaked into %v", gotUser8)
		}
	}
}

// TestAccessGrantSuppressesDefaultAllowedRealAuthorization covers the
// default-allow suppression contract: an administrator access grant, even a
// disabled one, owns its virtual destination and must never fall back to the
// gateway's default allowed_real_address grant.
func TestAccessGrantSuppressesDefaultAllowedRealAuthorization(t *testing.T) {
	now := time.Unix(1_800_000_100, 0)
	c := newTestControllerWithClock(t, "10.240.0.0/16", func() time.Time { return now })
	gateway := mustPeer(t)
	registered, err := c.RegisterGateway(gateway, &protocol.OverlayGatewayRegisterRequest{
		PeerId:               []byte(gateway),
		NetworkUid:           100,
		Region:               "site-a",
		RelayAddrs:           []string{"/ip4/127.0.0.1/udp/4002/quic-v1"},
		RealPrefixes:         []string{"192.168.31.0/24"},
		AllowedRealAddresses: []string{"192.168.31.99"},
		Capabilities:         []string{protocol.CapabilityAccessGrantRealV1},
		OverlayEnabled:       true,
	})
	if err != nil {
		t.Fatalf("register gateway: %v", err)
	}

	spec := AccessGrantSpec{
		Name: "user7-nas", RealPrefix: "192.168.31.99/32", GatewayPeerID: gateway.String(),
		AllowedUserIDs: []uint64{7}, Enabled: true,
		Permissions: []AccessGrantPermission{{Protocol: "tcp", Ports: "443"}},
	}
	saved, _, grantErr := c.ReplaceNetworkAccessGrants(100, []AccessGrantSpec{spec})
	if grantErr != nil {
		t.Fatalf("ReplaceNetworkAccessGrants: %v", grantErr)
	}
	if len(saved) != 1 {
		t.Fatalf("saved grants = %+v, want one", saved)
	}
	v99 := mustMapped(t, registered.GetPrefixes(), "192.168.31.99")

	user7 := Identity{DeviceID: 71, UserID: 7, PeerID: mustPeer(t), Networks: []uint64{100}}
	join7, oerr := c.Join(user7, &protocol.OverlayJoinRequest{Networks: []uint64{100}})
	if oerr != nil {
		t.Fatalf("Join user7: %v", oerr)
	}
	auth7 := authForGateway(t, join7.GetSessionAuthorizations(), gateway)
	for _, grant := range auth7.GetGrants() {
		if grant.GetDestPrefix() == v99 && grant.GetAccessGrantId() == 0 {
			t.Fatalf("default grant leaked for access-grant destination %s: %v", v99, grantStrings(auth7.GetGrants()))
		}
	}
	want7 := []string{
		fmt.Sprintf("%d|100|%s|tcp|443|virtual", saved[0].ID, v99),
		fmt.Sprintf("%d|100|192.168.31.99/32|tcp|443|real", saved[0].ID),
	}
	sort.Strings(want7)
	if got := grantStrings(auth7.GetGrants()); fmt.Sprint(got) != fmt.Sprint(want7) {
		t.Fatalf("enabled access grant grants = %v, want only grant-derived authorizations %v", got, want7)
	}

	user8 := Identity{DeviceID: 81, UserID: 8, PeerID: mustPeer(t), Networks: []uint64{100}}
	join8, oerr := c.Join(user8, &protocol.OverlayJoinRequest{Networks: []uint64{100}})
	if oerr != nil {
		t.Fatalf("Join user8: %v", oerr)
	}
	auth8 := authForGateway(t, join8.GetSessionAuthorizations(), gateway)
	for _, grant := range auth8.GetGrants() {
		if grant.GetDestPrefix() == v99 && grant.GetAccessGrantId() == 0 {
			t.Fatalf("user outside AllowedUserIDs received the default grant for %s: %v",
				v99, grantStrings(auth8.GetGrants()))
		}
	}
	if got := grantStrings(auth8.GetGrants()); len(got) != 0 {
		t.Fatalf("user outside AllowedUserIDs received authorizations %v, want none for %s", got, v99)
	}

	spec.Enabled = false
	if _, _, err := c.ReplaceNetworkAccessGrants(100, []AccessGrantSpec{spec}); err != nil {
		t.Fatalf("ReplaceNetworkAccessGrants(disabled): %v", err)
	}
	sync7, oerr := c.Sync(user7, &protocol.OverlaySyncRequest{SessionTag: join7.GetSessionTag()})
	if oerr != nil {
		t.Fatalf("Sync user7 after disabling grant: %v", oerr)
	}
	auth7Disabled := authForGateway(t, sync7.GetSessionAuthorizations(), gateway)
	for _, grant := range auth7Disabled.GetGrants() {
		if grant.GetDestPrefix() == v99 && grant.GetAccessGrantId() == 0 {
			t.Fatalf("disabled access grant reopened the default grant for %s: %v",
				v99, grantStrings(auth7Disabled.GetGrants()))
		}
	}
	if got := grantStrings(auth7Disabled.GetGrants()); len(got) != 0 {
		t.Fatalf("disabled access grant produced authorizations %v, want none for %s", got, v99)
	}
}
