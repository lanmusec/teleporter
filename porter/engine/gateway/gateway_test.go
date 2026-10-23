package gateway

import (
	"crypto/rand"
	"net"
	"testing"

	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"

	protocol "github.com/lanmusec/teleporter/proto"
)

func testGatewayInfo(t *testing.T, egress ...string) (*protocol.GatewayInfo, peer.ID) {
	t.Helper()
	priv, _, err := crypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pid, err := peer.IDFromPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return &protocol.GatewayInfo{
		NetworkUid: 7, PeerId: []byte(pid), EgressCidrs: egress, ProxyEnabled: true,
	}, pid
}

func TestCatalogPick(t *testing.T) {
	g1, id1 := testGatewayInfo(t, "192.168.1.0/24")
	g2, id2 := testGatewayInfo(t, "10.0.0.0/8")
	c, err := NewCatalog([]*protocol.GatewayInfo{g1, g2}, "")
	if err != nil {
		t.Fatal(err)
	}
	if g, err := c.Pick("192.168.1.9"); err != nil || g.PeerID != id1 {
		t.Fatalf("pick 192.168.1.9 = %v, %v", g, err)
	}
	if g, err := c.Pick("10.1.2.3"); err != nil || g.PeerID != id2 {
		t.Fatalf("pick 10.1.2.3 = %v, %v", g, err)
	}
	if _, err := c.Pick("8.8.8.8"); err == nil {
		t.Fatal("expected no-gateway error")
	}
	if g, err := c.Pick("example.com"); err != nil || g.PeerID != id1 {
		t.Fatalf("domain default = %v, %v", g, err)
	}

	preferred, err := NewCatalog([]*protocol.GatewayInfo{g1, g2}, id2.String())
	if err != nil {
		t.Fatal(err)
	}
	if g, err := preferred.Pick("10.9.9.9"); err != nil || g.PeerID != id2 {
		t.Fatalf("preferred match = %v, %v", g, err)
	}
	if g, err := preferred.Pick("192.168.1.9"); err != nil || g.PeerID != id1 {
		t.Fatalf("preferred fallback by egress = %v, %v", g, err)
	}
	if g, err := preferred.Pick("example.com"); err != nil || g.PeerID != id2 {
		t.Fatalf("domain preferred = %v, %v", g, err)
	}
}

func TestCatalogSkipsDisabled(t *testing.T) {
	g1, _ := testGatewayInfo(t, "192.168.1.0/24")
	g1.ProxyEnabled = false
	c, err := NewCatalog([]*protocol.GatewayInfo{g1}, "")
	if err != nil {
		t.Fatal(err)
	}
	if !c.Empty() {
		t.Fatal("disabled gateway should be skipped")
	}
	if _, err := c.Pick("192.168.1.1"); err == nil {
		t.Fatal("empty catalog should fail")
	}
}

func TestGatewayContains(t *testing.T) {
	g := &Gateway{}
	_, n, _ := net.ParseCIDR("192.168.1.0/24")
	g.egress = []*net.IPNet{n}
	if !g.contains(net.ParseIP("192.168.1.9")) || g.contains(net.ParseIP("192.168.2.9")) {
		t.Fatal("egress matching is wrong")
	}
}
