package store

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/njarr/overlink/internal/acl"
)

// testStoreBehavior 是所有 Store 实现共用的一致性测试。
func testStoreBehavior(t *testing.T, s Store) {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Millisecond)

	if _, err := s.GetNode(ctx, "nope"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetNode(absent) err = %v, want ErrNotFound", err)
	}

	// 组网 CRUD
	if err := s.CreateNetwork(ctx, Network{ID: "net-a", Name: "厂区A", CreatedAt: now}); err != nil {
		t.Fatalf("CreateNetwork: %v", err)
	}
	if err := s.CreateNetwork(ctx, Network{ID: "net-a", Name: "duplicate"}); !errors.Is(err, ErrExists) {
		t.Fatalf("CreateNetwork(dup) err = %v, want ErrExists", err)
	}
	if got, err := s.GetNetwork(ctx, "net-a"); err != nil || got.Name != "厂区A" || !got.CreatedAt.Equal(now) {
		t.Fatalf("GetNetwork = %+v, %v", got, err)
	}
	if _, err := s.GetNetwork(ctx, "ghost"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetNetwork(absent) err = %v, want ErrNotFound", err)
	}
	if nets, err := s.ListNetworks(ctx); err != nil || len(nets) < 2 || nets[0].ID >= nets[1].ID {
		t.Fatalf("ListNetworks = %+v, %v（应含 default 与 net-a 且有序）", nets, err)
	}
	if err := s.DeleteNetwork(ctx, "net-a"); err != nil {
		t.Fatalf("DeleteNetwork: %v", err)
	}
	if err := s.DeleteNetwork(ctx, "net-a"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("DeleteNetwork(again) err = %v, want ErrNotFound", err)
	}

	n := Node{
		PeerID:           "peerA",
		Network:          "default",
		Addrs:            []string{"/ip4/127.0.0.1/udp/14001/quic-v1"},
		ReachableSubnets: []string{"192.168.1.0/24"},
		Vnets:            []Vnet{{RealSubnet: "192.168.1.0/24", Cidr: "10.240.0.0/24", GatewayVIP: "10.240.0.1"}},
		Version:          "test",
		LastSeen:         now,
	}
	rev1, err := s.PutNode(ctx, n)
	if err != nil {
		t.Fatalf("PutNode: %v", err)
	}
	if rev1 == 0 {
		t.Fatal("revision must be > 0 after PutNode")
	}

	got, err := s.GetNode(ctx, "peerA")
	if err != nil {
		t.Fatalf("GetNode: %v", err)
	}
	if got.Version != "test" || got.Network != "default" || len(got.Addrs) != 1 || len(got.Vnets) != 1 || got.Vnets[0].Cidr != "10.240.0.0/24" {
		t.Fatalf("GetNode roundtrip mismatch: %+v", got)
	}
	if !got.LastSeen.Equal(now) {
		t.Fatalf("LastSeen = %v, want %v", got.LastSeen, now)
	}

	routes, err := s.Routes(ctx)
	if err != nil {
		t.Fatalf("Routes: %v", err)
	}
	if len(routes) != 1 || routes[0].VnetCIDR != "10.240.0.0/24" || routes[0].Subnet != "192.168.1.0/24" || routes[0].PeerID != "peerA" || routes[0].Network != "default" {
		t.Fatalf("Routes = %+v", routes)
	}

	later := now.Add(time.Minute)
	if err := s.TouchNode(ctx, "peerA", later); err != nil {
		t.Fatalf("TouchNode: %v", err)
	}
	rev2, err := s.Revision(ctx)
	if err != nil {
		t.Fatalf("Revision: %v", err)
	}
	if rev2 != rev1 {
		t.Fatalf("TouchNode must not bump revision: %d -> %d", rev1, rev2)
	}
	got, _ = s.GetNode(ctx, "peerA")
	if !got.LastSeen.Equal(later) {
		t.Fatalf("TouchNode LastSeen = %v, want %v", got.LastSeen, later)
	}

	if err := s.TouchNode(ctx, "ghost", later); !errors.Is(err, ErrNotFound) {
		t.Fatalf("TouchNode(absent) err = %v, want ErrNotFound", err)
	}

	n.Addrs = append(n.Addrs, "/ip4/203.0.113.7/udp/14001/quic-v1")
	rev3, err := s.PutNode(ctx, n)
	if err != nil {
		t.Fatalf("PutNode(update): %v", err)
	}
	if rev3 != rev2+1 {
		t.Fatalf("revision after update = %d, want %d", rev3, rev2+1)
	}

	nodes, err := s.ListNodes(ctx)
	if err != nil {
		t.Fatalf("ListNodes: %v", err)
	}
	if len(nodes) != 1 || len(nodes[0].Addrs) != 2 {
		t.Fatalf("ListNodes = %+v", nodes)
	}

	expired, err := s.ExpireNodes(ctx, later.Add(time.Second))
	if err != nil {
		t.Fatalf("ExpireNodes: %v", err)
	}
	if len(expired) != 1 || expired[0] != "peerA" {
		t.Fatalf("expired = %v, want [peerA]", expired)
	}
	rev4, _ := s.Revision(ctx)
	if rev4 != rev3+1 {
		t.Fatalf("revision after expire = %d, want %d", rev4, rev3+1)
	}
	if _, err := s.GetNode(ctx, "peerA"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expired node still present: %v", err)
	}
	if routes, _ := s.Routes(ctx); len(routes) != 0 {
		t.Fatalf("routes not cleared after expire: %+v", routes)
	}

	expired, err = s.ExpireNodes(ctx, time.Now().Add(time.Hour))
	if err != nil || len(expired) != 0 {
		t.Fatalf("ExpireNodes(no-op) = %v, %v", expired, err)
	}
	rev5, _ := s.Revision(ctx)
	if rev5 != rev4 {
		t.Fatal("empty expire must not bump revision")
	}

	rev6, err := s.PutNode(ctx, n)
	if err != nil || rev6 != rev4+1 {
		t.Fatalf("re-register after expire: rev=%d err=%v, want %d", rev6, err, rev4+1)
	}

	relayA := Relay{PeerID: "relayA", Addrs: []string{"/ip4/203.0.113.9/udp/4001/quic-v1"}, Region: "test", MaxReservations: 10, LastSeen: now}
	relayB := Relay{PeerID: "relayB", Addrs: []string{"/ip4/203.0.113.10/udp/4001/quic-v1"}, Region: "test", MaxReservations: 20, LastSeen: later}
	if err := s.PutRelay(ctx, relayA); err != nil {
		t.Fatalf("PutRelay: %v", err)
	}
	if err := s.PutRelay(ctx, relayB); err != nil {
		t.Fatalf("PutRelay: %v", err)
	}

	relays, err := s.ListRelays(ctx)
	if err != nil {
		t.Fatalf("ListRelays: %v", err)
	}
	if len(relays) != 2 || relays[0].PeerID != "relayA" || relays[1].PeerID != "relayB" {
		t.Fatalf("relays = %+v", relays)
	}
	if relays[0].Region != "test" || relays[0].MaxReservations != 10 || len(relays[0].Addrs) != 1 {
		t.Fatalf("relayA fields = %+v", relays[0])
	}

	if err := s.PutRelay(ctx, relayA); err != nil {
		t.Fatalf("PutRelay(renew): %v", err)
	}
	revAfterRelay, _ := s.Revision(ctx)
	if revAfterRelay != rev6 {
		t.Fatalf("relay ops must not bump revision: %d -> %d", rev6, revAfterRelay)
	}

	expiredRelays, err := s.ExpireRelays(ctx, now.Add(30*time.Second))
	if err != nil {
		t.Fatalf("ExpireRelays: %v", err)
	}
	if len(expiredRelays) != 1 || expiredRelays[0] != "relayA" {
		t.Fatalf("expiredRelays = %v, want [relayA]", expiredRelays)
	}
	if relays, _ := s.ListRelays(ctx); len(relays) != 1 || relays[0].PeerID != "relayB" {
		t.Fatalf("relays after expire = %+v", relays)
	}
	expiredRelays, err = s.ExpireRelays(ctx, later.Add(time.Minute))
	if err != nil || len(expiredRelays) != 1 || expiredRelays[0] != "relayB" {
		t.Fatalf("ExpireRelays(all) = %v, %v", expiredRelays, err)
	}

	// ACL
	revBeforeACL, _ := s.Revision(ctx)
	r1, rev1, err := s.PutACL(ctx, acl.Rule{Network: "default", SourceVNet: "10.240.1.0/24", DestVNet: "10.240.2.0/24", Protocol: "tcp", Ports: "80,443"})
	if err != nil || r1.ID == 0 {
		t.Fatalf("PutACL(insert) = %+v, %v", r1, err)
	}
	if rev1 != revBeforeACL+1 {
		t.Fatalf("revision after PutACL = %d, want %d", rev1, revBeforeACL+1)
	}
	r2, _, err := s.PutACL(ctx, acl.Rule{Network: "net-b", SourceVNet: "10.240.2.0/24", DestVNet: "10.240.1.0/24", Protocol: "icmp"})
	if err != nil || r2.ID == r1.ID {
		t.Fatalf("PutACL(second) = %+v, %v", r2, err)
	}
	// 更新既有规则
	r1.Protocol = "udp"
	r1.Ports = "53"
	updated, _, err := s.PutACL(ctx, r1)
	if err != nil || updated.Protocol != "udp" {
		t.Fatalf("PutACL(update) = %+v, %v", updated, err)
	}
	if _, _, err := s.PutACL(ctx, acl.Rule{ID: 9999, SourceVNet: "10.0.0.0/8", DestVNet: "10.0.1.0/24"}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("PutACL(update missing) err = %v, want ErrNotFound", err)
	}

	rules, err := s.ListACL(ctx)
	if err != nil || len(rules) != 2 {
		t.Fatalf("ListACL = %+v, %v", rules, err)
	}
	if rules[0].Protocol != "udp" || rules[0].Ports != "53" || rules[0].Network != "default" {
		t.Fatalf("updated rule mismatch: %+v", rules[0])
	}
	if rules[1].Network != "net-b" {
		t.Fatalf("second rule network mismatch: %+v", rules[1])
	}

	revBeforeDel, _ := s.Revision(ctx)
	revDel, err := s.DeleteACL(ctx, r2.ID)
	if err != nil || revDel != revBeforeDel+1 {
		t.Fatalf("DeleteACL = %d, %v", revDel, err)
	}
	if _, err := s.DeleteACL(ctx, r2.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("DeleteACL(missing) err = %v, want ErrNotFound", err)
	}
	if rules, _ := s.ListACL(ctx); len(rules) != 1 || rules[0].ID != r1.ID {
		t.Fatalf("ListACL after delete = %+v", rules)
	}
}
