package store

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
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
	} else if got.DefaultConfig.RenewIntervalSec != 20 || !got.DefaultConfig.MSSClamp || !got.DefaultConfig.DatapathEnabled || got.ConfigRevision != 0 {
		t.Fatalf("建网应种子系统默认配置: %+v", got)
	}
	if _, err := s.GetNetwork(ctx, "ghost"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetNetwork(absent) err = %v, want ErrNotFound", err)
	}
	if nets, err := s.ListNetworks(ctx); err != nil || len(nets) != 1 || nets[0].ID != "net-a" {
		t.Fatalf("ListNetworks = %+v, %v（无预置网络，应恰含 net-a）", nets, err)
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
	if err := s.TouchNode(ctx, "peerA", later, 7, true); err != nil {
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
	if got.AppliedConfigRevision != 7 || !got.RestartPending {
		t.Fatalf("TouchNode 应用状态 = rev %d pending %v, want 7/true", got.AppliedConfigRevision, got.RestartPending)
	}

	if err := s.TouchNode(ctx, "ghost", later, 0, false); !errors.Is(err, ErrNotFound) {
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

	// —— C1 准入：enroll token 与 known_peers ——

	hashA := sha256.Sum256([]byte("ol-enr-aaa"))
	if err := s.CreateToken(ctx, Token{ID: "tok-1", Network: "net-a", ExpiresAt: now.Add(time.Hour), UsesLeft: 2, CreatedAt: now}, hashA[:]); err != nil {
		t.Fatalf("CreateToken: %v", err)
	}
	if err := s.CreateToken(ctx, Token{ID: "tok-1", Network: "net-a", ExpiresAt: now.Add(time.Hour), UsesLeft: 1}, hashA[:]); !errors.Is(err, ErrExists) {
		t.Fatalf("CreateToken(dup id) err = %v, want ErrExists", err)
	}
	if toks, err := s.ListTokens(ctx); err != nil || len(toks) != 1 || toks[0].ID != "tok-1" || toks[0].UsesLeft != 2 {
		t.Fatalf("ListTokens = %+v, %v", toks, err)
	}

	got1, err := s.ConsumeToken(ctx, hashA[:], "peer1", now)
	if err != nil || got1.UsesLeft != 1 || len(got1.UsedBy) != 1 || got1.UsedBy[0] != "peer1" {
		t.Fatalf("ConsumeToken#1 = %+v, %v", got1, err)
	}
	got2, err := s.ConsumeToken(ctx, hashA[:], "peer2", now)
	if err != nil || got2.UsesLeft != 0 || len(got2.UsedBy) != 2 {
		t.Fatalf("ConsumeToken#2 = %+v, %v", got2, err)
	}
	if _, err := s.ConsumeToken(ctx, hashA[:], "peer3", now); !errors.Is(err, ErrTokenExhausted) {
		t.Fatalf("ConsumeToken(exhausted) err = %v, want ErrTokenExhausted", err)
	}

	hashB := sha256.Sum256([]byte("ol-enr-bbb"))
	if err := s.CreateToken(ctx, Token{ID: "tok-2", Network: "net-a", ExpiresAt: now.Add(-time.Minute), UsesLeft: 1, CreatedAt: now}, hashB[:]); err != nil {
		t.Fatalf("CreateToken(expired): %v", err)
	}
	if _, err := s.ConsumeToken(ctx, hashB[:], "peer1", now); !errors.Is(err, ErrTokenExpired) {
		t.Fatalf("ConsumeToken(expired) err = %v, want ErrTokenExpired", err)
	}
	hashC := sha256.Sum256([]byte("ol-enr-ccc"))
	if _, err := s.ConsumeToken(ctx, hashC[:], "peer1", now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("ConsumeToken(unknown) err = %v, want ErrNotFound", err)
	}

	// 吊销后与未知同响应
	if err := s.DeleteToken(ctx, "tok-1"); err != nil {
		t.Fatalf("DeleteToken: %v", err)
	}
	if _, err := s.ConsumeToken(ctx, hashA[:], "peer4", now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("ConsumeToken(revoked) err = %v, want ErrNotFound", err)
	}
	if err := s.DeleteToken(ctx, "tok-1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("DeleteToken(again) err = %v, want ErrNotFound", err)
	}

	// known_peers：幂等覆盖且保留首次入网时间
	if err := s.PutKnownPeer(ctx, KnownPeer{PeerID: "peerK", Network: "net-a", FirstEnrolledAt: now}); err != nil {
		t.Fatalf("PutKnownPeer: %v", err)
	}
	if err := s.PutKnownPeer(ctx, KnownPeer{PeerID: "peerK", Network: "net-a", FirstEnrolledAt: later}); err != nil {
		t.Fatalf("PutKnownPeer(re): %v", err)
	}
	k, err := s.GetKnownPeer(ctx, "peerK")
	if err != nil || k.Network != "net-a" || !k.FirstEnrolledAt.Equal(now) {
		t.Fatalf("GetKnownPeer = %+v, %v（须保留首次入网时间）", k, err)
	}
	if ks, err := s.ListKnownPeers(ctx); err != nil || len(ks) != 1 || ks[0].PeerID != "peerK" {
		t.Fatalf("ListKnownPeers = %+v, %v", ks, err)
	}
	if err := s.DeleteKnownPeer(ctx, "peerK"); err != nil {
		t.Fatalf("DeleteKnownPeer: %v", err)
	}
	if _, err := s.GetKnownPeer(ctx, "peerK"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetKnownPeer(after delete) err = %v, want ErrNotFound", err)
	}
	if err := s.DeleteKnownPeer(ctx, "peerK"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("DeleteKnownPeer(again) err = %v, want ErrNotFound", err)
	}

	// DeleteNode（吊销）：删除节点与路由并递增 revision
	revBeforeDelNode, _ := s.Revision(ctx)
	if err := s.DeleteNode(ctx, "peerA"); err != nil {
		t.Fatalf("DeleteNode: %v", err)
	}
	revAfterDelNode, _ := s.Revision(ctx)
	if revAfterDelNode != revBeforeDelNode+1 {
		t.Fatalf("revision after DeleteNode = %d, want %d", revAfterDelNode, revBeforeDelNode+1)
	}
	if _, err := s.GetNode(ctx, "peerA"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetNode(after DeleteNode) err = %v, want ErrNotFound", err)
	}
	if routes, _ := s.Routes(ctx); len(routes) != 0 {
		t.Fatalf("routes after DeleteNode = %+v", routes)
	}
	if err := s.DeleteNode(ctx, "peerA"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("DeleteNode(again) err = %v, want ErrNotFound", err)
	}

	// —— C2 配置：网络默认 / 节点覆盖 / 中继 ——

	if err := s.CreateNetwork(ctx, Network{ID: "net-cfg"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UpdateNetworkConfig(ctx, "ghost", SystemDefaultConfig()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("UpdateNetworkConfig(ghost) err = %v, want ErrNotFound", err)
	}
	cfg := SystemDefaultConfig()
	cfg.RenewIntervalSec = 7
	cfg.ReachableSubnets = []string{"10.9.0.0/16"}
	revCfg, err := s.UpdateNetworkConfig(ctx, "net-cfg", cfg)
	if err != nil || revCfg != 1 {
		t.Fatalf("UpdateNetworkConfig = %d, %v", revCfg, err)
	}
	revCfg2, err := s.UpdateNetworkConfig(ctx, "net-cfg", cfg)
	if err != nil || revCfg2 != 2 {
		t.Fatalf("UpdateNetworkConfig#2 = %d, %v", revCfg2, err)
	}
	gotNet, err := s.GetNetwork(ctx, "net-cfg")
	if err != nil || gotNet.DefaultConfig.RenewIntervalSec != 7 || gotNet.ConfigRevision != 2 || len(gotNet.DefaultConfig.ReachableSubnets) != 1 {
		t.Fatalf("GetNetwork cfg = %+v, %v", gotNet, err)
	}

	if _, _, err := s.GetNodeConfig(ctx, "peer-cfg"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetNodeConfig(absent) err = %v, want ErrNotFound", err)
	}
	irt := uint32(33)
	ov := NodeConfigOverride{ReachableSubnets: []string{"172.16.0.0/24"}, RenewIntervalSec: &irt}
	revN, err := s.PutNodeConfig(ctx, "peer-cfg", "net-cfg", ov)
	if err != nil || revN != 1 {
		t.Fatalf("PutNodeConfig = %d, %v", revN, err)
	}
	revN2, err := s.PutNodeConfig(ctx, "peer-cfg", "net-cfg", ov)
	if err != nil || revN2 != 2 {
		t.Fatalf("PutNodeConfig#2 = %d, %v", revN2, err)
	}
	gotOv, gotRev, err := s.GetNodeConfig(ctx, "peer-cfg")
	if err != nil || gotRev != 2 || gotOv.RenewIntervalSec == nil || *gotOv.RenewIntervalSec != 33 || len(gotOv.ReachableSubnets) != 1 {
		t.Fatalf("GetNodeConfig = %+v %d, %v", gotOv, gotRev, err)
	}
	if err := s.DeleteNodeConfig(ctx, "peer-cfg"); err != nil {
		t.Fatalf("DeleteNodeConfig: %v", err)
	}
	if _, _, err := s.GetNodeConfig(ctx, "peer-cfg"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetNodeConfig(after delete) err = %v, want ErrNotFound", err)
	}
	if err := s.DeleteNodeConfig(ctx, "peer-cfg"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("DeleteNodeConfig(again) err = %v, want ErrNotFound", err)
	}

	rc, err := s.GetRelayConfig(ctx)
	if err != nil || rc.MaxReservations != 4096 || rc.Region != "default" {
		t.Fatalf("GetRelayConfig default = %+v, %v", rc, err)
	}
	if err := s.UpdateRelayConfig(ctx, RelayConfig{Region: "sh-1", MaxReservations: 8, CircuitDurationSec: 60, CircuitDataBytes: 1 << 20}); err != nil {
		t.Fatalf("UpdateRelayConfig: %v", err)
	}
	rc, err = s.GetRelayConfig(ctx)
	if err != nil || rc.Region != "sh-1" || rc.MaxReservations != 8 || rc.CircuitDurationSec != 60 {
		t.Fatalf("GetRelayConfig = %+v, %v", rc, err)
	}

	// —— 虚拟段分配（owner 间接化与 parent 层级：多租户/多用户预留） ——

	if _, err := s.GetVnetSegmentByOwner(ctx, "network", "ghost"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetVnetSegmentByOwner(absent) err = %v, want ErrNotFound", err)
	}
	seg := VnetSegment{Cidr: "10.240.0.0/20", OwnerType: "network", OwnerID: "net-cfg", CreatedAt: now}
	if err := s.CreateVnetSegment(ctx, seg); err != nil {
		t.Fatalf("CreateVnetSegment: %v", err)
	}
	if err := s.CreateVnetSegment(ctx, seg); !errors.Is(err, ErrExists) {
		t.Fatalf("CreateVnetSegment(dup owner) err = %v, want ErrExists", err)
	}
	gotSeg, err := s.GetVnetSegmentByOwner(ctx, "network", "net-cfg")
	if err != nil || gotSeg.Cidr != "10.240.0.0/20" || gotSeg.OwnerID != "net-cfg" || !gotSeg.CreatedAt.Equal(now) {
		t.Fatalf("GetVnetSegmentByOwner = %+v, %v", gotSeg, err)
	}

	// 层级预留验证：同一张表可承载其它 owner 类型与 parent 关系（未来 租户段→网络段）
	if err := s.CreateVnetSegment(ctx, VnetSegment{Cidr: "10.240.0.0/16", OwnerType: "tenant", OwnerID: "t-1", CreatedAt: now}); err != nil {
		t.Fatalf("CreateVnetSegment(tenant): %v", err)
	}
	tenant, err := s.GetVnetSegmentByOwner(ctx, "tenant", "t-1")
	if err != nil || tenant.ID == 0 {
		t.Fatalf("GetVnetSegmentByOwner(tenant) = %+v, %v", tenant, err)
	}
	if err := s.CreateVnetSegment(ctx, VnetSegment{Cidr: "10.240.0.0/20", ParentID: &tenant.ID, OwnerType: "network", OwnerID: "net-nested"}); err != nil {
		t.Fatalf("CreateVnetSegment(nested): %v", err)
	}
	nested, err := s.GetVnetSegmentByOwner(ctx, "network", "net-nested")
	if err != nil || nested.ParentID == nil || *nested.ParentID != tenant.ID {
		t.Fatalf("nested segment = %+v, %v（parent 层级应保留）", nested, err)
	}

	segs, err := s.ListVnetSegments(ctx)
	if err != nil || len(segs) != 3 || segs[0].Cidr != "10.240.0.0/16" {
		t.Fatalf("ListVnetSegments = %+v, %v", segs, err)
	}
	if err := s.UpdateVnetSegment(ctx, "network", "net-cfg", "10.240.16.0/20"); err != nil {
		t.Fatalf("UpdateVnetSegment: %v", err)
	}
	if gotSeg, _ := s.GetVnetSegmentByOwner(ctx, "network", "net-cfg"); gotSeg.Cidr != "10.240.16.0/20" {
		t.Fatalf("segment after update = %+v", gotSeg)
	}
	if err := s.UpdateVnetSegment(ctx, "network", "ghost", "10.240.32.0/20"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("UpdateVnetSegment(absent) err = %v, want ErrNotFound", err)
	}
	if err := s.DeleteVnetSegment(ctx, "network", "net-cfg"); err != nil {
		t.Fatalf("DeleteVnetSegment: %v", err)
	}
	if _, err := s.GetVnetSegmentByOwner(ctx, "network", "net-cfg"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("segment after delete = %v, want ErrNotFound", err)
	}
	if err := s.DeleteVnetSegment(ctx, "network", "net-cfg"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("DeleteVnetSegment(again) err = %v, want ErrNotFound", err)
	}
}

// TestTokenConsumeAtomic 并发扣减不允许超发（uses 上限是硬约束）。
func TestTokenConsumeAtomic(t *testing.T) {
	s := NewMem()
	ctx := context.Background()
	hash := sha256.Sum256([]byte("ol-enr-concurrent"))
	if err := s.CreateToken(ctx, Token{ID: "tok-c", Network: "net-a", ExpiresAt: time.Now().Add(time.Hour), UsesLeft: 10, CreatedAt: time.Now()}, hash[:]); err != nil {
		t.Fatal(err)
	}
	const workers = 40
	var wg sync.WaitGroup
	var ok int64
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if _, err := s.ConsumeToken(ctx, hash[:], fmt.Sprintf("peer-%d", i), time.Now()); err == nil {
				atomic.AddInt64(&ok, 1)
			}
		}(i)
	}
	wg.Wait()
	if ok != 10 {
		t.Fatalf("successful consumes = %d, want 10", ok)
	}
}
