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

	"github.com/lanmusec/teleporter/shared/proxyacl"
)

// mustCreateUser 创建用户并返回 ID（角色为空时 store 默认 user）。
func mustCreateUser(t *testing.T, s Store, username, role string) uint64 {
	t.Helper()
	id, err := s.CreateUser(context.Background(), User{Username: username, Role: role, PasswordHash: "hash-" + username})
	if err != nil || id == 0 {
		t.Fatalf("CreateUser(%s) = %d, %v", username, id, err)
	}
	return id
}

// mustCreateNetwork 创建网络并返回持久化后的记录。
func mustCreateNetwork(t *testing.T, s Store, id string, owner uint64) Network {
	t.Helper()
	ctx := context.Background()
	if err := s.CreateNetwork(ctx, Network{ID: id, Name: id, OwnerUserID: owner}); err != nil {
		t.Fatalf("CreateNetwork(%s): %v", id, err)
	}
	n, err := s.GetNetworkByID(ctx, id)
	if err != nil {
		t.Fatalf("GetNetworkByID(%s): %v", id, err)
	}
	return n
}

// testStoreBehavior 是所有 Store 实现共用的一致性测试。
func testStoreBehavior(t *testing.T, s Store) {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Millisecond)

	if _, err := s.GetNode(ctx, "nope"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetNode(absent) err = %v, want ErrNotFound", err)
	}
	if _, _, err := s.LoadOverlayState(ctx); !errors.Is(err, ErrNotFound) {
		t.Fatalf("LoadOverlayState(absent) err = %v, want ErrNotFound", err)
	}
	overlayState := []byte(`{"version":1}`)
	if err := s.SaveOverlayState(ctx, 7, overlayState); err != nil {
		t.Fatalf("SaveOverlayState: %v", err)
	}
	overlayState[0] = 'x'
	revision, loaded, err := s.LoadOverlayState(ctx)
	if err != nil || revision != 7 || string(loaded) != `{"version":1}` {
		t.Fatalf("LoadOverlayState = %d %s %v", revision, loaded, err)
	}
	if err := s.SaveOverlayState(ctx, 8, []byte(`{"version":1,"revision":8}`)); err != nil {
		t.Fatalf("upsert overlay state: %v", err)
	}
	if revision, loaded, err = s.LoadOverlayState(ctx); err != nil || revision != 8 || string(loaded) != `{"version":1,"revision":8}` {
		t.Fatalf("updated overlay state = %d %s %v", revision, loaded, err)
	}

	// —— 用户 ——
	adminID := mustCreateUser(t, s, "admin", UserRoleAdmin)
	aliceID := mustCreateUser(t, s, "alice", "")
	bobID := mustCreateUser(t, s, "bob", UserRoleUser)
	carolID := mustCreateUser(t, s, "carol", "")

	if _, err := s.CreateUser(ctx, User{Username: "admin"}); !errors.Is(err, ErrExists) {
		t.Fatalf("CreateUser(dup username) err = %v, want ErrExists", err)
	}
	if _, err := s.CreateUser(ctx, User{}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("CreateUser(empty username) err = %v, want ErrInvalidArgument", err)
	}
	if _, err := s.CreateUser(ctx, User{Username: "badrole", Role: "owner"}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("CreateUser(bad role) err = %v, want ErrInvalidArgument", err)
	}
	alice, err := s.GetUserByID(ctx, aliceID)
	if err != nil || alice.Username != "alice" || alice.Role != UserRoleUser || alice.PasswordHash != "hash-alice" || alice.Disabled {
		t.Fatalf("GetUserByID = %+v, %v", alice, err)
	}
	if u, err := s.GetUserByUsername(ctx, "alice"); err != nil || u.ID != aliceID {
		t.Fatalf("GetUserByUsername = %+v, %v", u, err)
	}
	if _, err := s.GetUserByUsername(ctx, "ghost"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetUserByUsername(absent) err = %v, want ErrNotFound", err)
	}
	if err := s.SetUserPasswordHash(ctx, aliceID, "hash-a2"); err != nil {
		t.Fatalf("SetUserPasswordHash: %v", err)
	}
	if err := s.SetUserMustChangePassword(ctx, aliceID, true); err != nil {
		t.Fatalf("SetUserMustChangePassword: %v", err)
	}
	loginAt := now.Add(time.Minute)
	if err := s.TouchUserLogin(ctx, aliceID, loginAt); err != nil {
		t.Fatalf("TouchUserLogin: %v", err)
	}
	alice, _ = s.GetUserByID(ctx, aliceID)
	if alice.PasswordHash != "hash-a2" || !alice.MustChangePassword || !alice.LastLoginAt.Equal(loginAt) {
		t.Fatalf("user setters = %+v", alice)
	}
	if users, err := s.ListUsers(ctx); err != nil || len(users) != 4 {
		t.Fatalf("ListUsers = %+v, %v", users, err)
	}
	if err := s.SetUserMustChangePassword(ctx, 9999, true); !errors.Is(err, ErrNotFound) {
		t.Fatalf("SetUserMustChangePassword(absent) err = %v, want ErrNotFound", err)
	}

	// —— last-admin invariant ——
	if n, err := s.CountEnabledAdmins(ctx); err != nil || n != 1 {
		t.Fatalf("CountEnabledAdmins = %d, %v, want 1", n, err)
	}
	if err := s.SetUserRole(ctx, adminID, UserRoleUser); !errors.Is(err, ErrLastAdmin) {
		t.Fatalf("demote last admin err = %v, want ErrLastAdmin", err)
	}
	if err := s.SetUserDisabled(ctx, adminID, true); !errors.Is(err, ErrLastAdmin) {
		t.Fatalf("disable last admin err = %v, want ErrLastAdmin", err)
	}
	if err := s.SetUserRole(ctx, aliceID, UserRoleAdmin); err != nil {
		t.Fatalf("promote alice: %v", err)
	}
	if err := s.SetUserRole(ctx, adminID, UserRoleUser); err != nil {
		t.Fatalf("demote admin with second admin: %v", err)
	}
	if n, _ := s.CountEnabledAdmins(ctx); n != 1 {
		t.Fatalf("enabled admins = %d, want 1", n)
	}
	if err := s.SetUserRole(ctx, carolID, UserRoleAdmin); err != nil {
		t.Fatalf("promote carol: %v", err)
	}
	if err := s.SetUserDisabled(ctx, aliceID, true); err != nil {
		t.Fatalf("disable alice with carol admin: %v", err)
	}
	if n, _ := s.CountEnabledAdmins(ctx); n != 1 {
		t.Fatalf("enabled admins after disable = %d, want 1", n)
	}
	if err := s.SetUserDisabled(ctx, aliceID, false); err != nil {
		t.Fatalf("re-enable alice: %v", err)
	}
	if err := s.SetUserDisabled(ctx, carolID, true); err != nil {
		t.Fatalf("disable carol: %v", err)
	}
	if err := s.SetUserRole(ctx, bobID, UserRoleAdmin); err != nil {
		t.Fatalf("promote bob: %v", err)
	}
	if err := s.SetUserRole(ctx, bobID, UserRoleUser); err != nil {
		t.Fatalf("demote bob: %v", err)
	}
	if err := s.SetUserRole(ctx, bobID, "root"); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("SetUserRole(invalid) err = %v, want ErrInvalidArgument", err)
	}
	if err := s.SetUserRole(ctx, 9999, UserRoleUser); !errors.Is(err, ErrNotFound) {
		t.Fatalf("SetUserRole(absent) err = %v, want ErrNotFound", err)
	}
	if err := s.SetUserDisabled(ctx, 9999, true); !errors.Is(err, ErrNotFound) {
		t.Fatalf("SetUserDisabled(absent) err = %v, want ErrNotFound", err)
	}
	// 当前启用 admin：alice；carol 禁用后不计入。
	if n, _ := s.CountEnabledAdmins(ctx); n != 1 {
		t.Fatalf("enabled admins = %d, want 1 (alice)", n)
	}

	// —— 网络与全局 slug ——
	if err := s.CreateNetwork(ctx, Network{ID: "net-x"}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("CreateNetwork(no owner) err = %v, want ErrInvalidArgument", err)
	}
	if err := s.CreateNetwork(ctx, Network{ID: "net-x", OwnerUserID: 9999}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("CreateNetwork(absent owner) err = %v, want ErrNotFound", err)
	}
	if err := s.CreateNetwork(ctx, Network{ID: "net-a", Name: "厂区A", OwnerUserID: aliceID, CreatedAt: now}); err != nil {
		t.Fatalf("CreateNetwork: %v", err)
	}
	if err := s.CreateNetwork(ctx, Network{ID: "net-a", Name: "dup", OwnerUserID: bobID}); !errors.Is(err, ErrExists) {
		t.Fatalf("CreateNetwork(dup global slug) err = %v, want ErrExists", err)
	}
	netA, err := s.GetNetworkByID(ctx, "net-a")
	if err != nil || netA.UID == 0 || netA.Name != "厂区A" || netA.OwnerUserID != aliceID || !netA.CreatedAt.Equal(now) {
		t.Fatalf("GetNetworkByID = %+v, %v", netA, err)
	}
	if netA.DefaultConfig.RenewIntervalSec != 20 || netA.DefaultConfig.ProxyMaxStreams == 0 || netA.ConfigRevision != 0 {
		t.Fatalf("建网应种子系统默认配置: %+v", netA)
	}
	if got, err := s.GetNetworkByUID(ctx, netA.UID); err != nil || got.UID != netA.UID || got.ID != "net-a" {
		t.Fatalf("GetNetworkByUID = %+v, %v", got, err)
	}
	if _, err := s.GetNetworkByID(ctx, "ghost"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetNetworkByID(absent) err = %v, want ErrNotFound", err)
	}
	if _, err := s.GetNetworkByUID(ctx, 9999); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetNetworkByUID(absent) err = %v, want ErrNotFound", err)
	}

	// 任何用户可建网并成为 owner。
	netB := mustCreateNetwork(t, s, "net-b", bobID)
	if netB.OwnerUserID != bobID || netB.UID == netA.UID {
		t.Fatalf("net-b = %+v", netB)
	}
	if nets, err := s.ListNetworksForUser(ctx, aliceID); err != nil || len(nets) != 1 || nets[0].UID != netA.UID {
		t.Fatalf("ListNetworksForUser(alice) = %+v, %v", nets, err)
	}
	if nets, err := s.ListNetworksForUser(ctx, bobID); err != nil || len(nets) != 1 || nets[0].UID != netB.UID {
		t.Fatalf("ListNetworksForUser(bob) = %+v, %v", nets, err)
	}
	if nets, err := s.ListNetworks(ctx); err != nil || len(nets) != 2 {
		t.Fatalf("ListNetworks = %+v, %v", nets, err)
	}

	// —— 只读成员：仅能添加已存在且启用的用户 ——
	if err := s.AddNetworkMember(ctx, netA.UID, bobID, aliceID); err != nil {
		t.Fatalf("AddNetworkMember: %v", err)
	}
	if err := s.AddNetworkMember(ctx, netA.UID, bobID, aliceID); !errors.Is(err, ErrExists) {
		t.Fatalf("AddNetworkMember(dup) err = %v, want ErrExists", err)
	}
	if err := s.AddNetworkMember(ctx, netA.UID, 9999, aliceID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("AddNetworkMember(absent user) err = %v, want ErrNotFound", err)
	}
	if err := s.AddNetworkMember(ctx, netA.UID, carolID, aliceID); !errors.Is(err, ErrUserDisabled) {
		t.Fatalf("AddNetworkMember(disabled user) err = %v, want ErrUserDisabled", err)
	}
	if err := s.AddNetworkMember(ctx, 9999, bobID, aliceID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("AddNetworkMember(absent network) err = %v, want ErrNotFound", err)
	}
	mem, err := s.GetNetworkMember(ctx, netA.UID, bobID)
	if err != nil || mem.NetworkUID != netA.UID || mem.UserID != bobID || mem.AddedBy != aliceID || mem.Username != "bob" {
		t.Fatalf("GetNetworkMember = %+v, %v", mem, err)
	}
	if _, err := s.GetNetworkMember(ctx, netA.UID, carolID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetNetworkMember(absent) err = %v, want ErrNotFound", err)
	}
	members, err := s.ListNetworkMembers(ctx, netA.UID)
	if err != nil || len(members) != 1 || members[0].UserID != bobID || members[0].Username != "bob" {
		t.Fatalf("ListNetworkMembers = %+v, %v", members, err)
	}
	if _, err := s.ListNetworkMembers(ctx, 9999); !errors.Is(err, ErrNotFound) {
		t.Fatalf("ListNetworkMembers(absent network) err = %v, want ErrNotFound", err)
	}
	if nets, err := s.ListNetworksForUser(ctx, bobID); err != nil || len(nets) != 2 {
		t.Fatalf("ListNetworksForUser(bob, member) = %+v, %v", nets, err)
	}
	if err := s.RemoveNetworkMember(ctx, netA.UID, bobID); err != nil {
		t.Fatalf("RemoveNetworkMember: %v", err)
	}
	if err := s.RemoveNetworkMember(ctx, netA.UID, bobID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("RemoveNetworkMember(again) err = %v, want ErrNotFound", err)
	}
	if err := s.RemoveNetworkMember(ctx, 9999, bobID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("RemoveNetworkMember(absent network) err = %v, want ErrNotFound", err)
	}
	// 重新加入供可见性验证。
	if err := s.AddNetworkMember(ctx, netA.UID, bobID, aliceID); err != nil {
		t.Fatalf("AddNetworkMember(re-add): %v", err)
	}

	// —— 节点 / 代理能力 ——
	n := Node{
		PeerID:        "peerA",
		NetworkUID:    netA.UID,
		Addrs:         []string{"/ip4/127.0.0.1/udp/14001/quic-v1"},
		EgressCIDRs:   []string{"192.168.1.0/24"},
		ProxyEnabled:  true,
		ProxyProtocol: "test-proxy",
		Version:       "test",
		LastSeen:      now,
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
	if got.Version != "test" || got.NetworkUID != netA.UID || len(got.Addrs) != 1 ||
		len(got.EgressCIDRs) != 1 || got.EgressCIDRs[0] != "192.168.1.0/24" ||
		!got.ProxyEnabled || got.ProxyProtocol != "test-proxy" {
		t.Fatalf("GetNode roundtrip mismatch: %+v", got)
	}
	if !got.LastSeen.Equal(now) {
		t.Fatalf("LastSeen = %v, want %v", got.LastSeen, now)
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
	if !got.LastSeen.Equal(later) || got.AppliedConfigRevision != 7 || !got.RestartPending {
		t.Fatalf("TouchNode 应用状态 = %+v", got)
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
	if nodes, err := s.ListNodes(ctx); err != nil || len(nodes) != 1 || len(nodes[0].Addrs) != 2 {
		t.Fatalf("ListNodes = %+v, %v", nodes, err)
	}
	// 不同网络可以声明相同出口 CIDR（代理出口不参与全局唯一性）。
	if _, err := s.PutNode(ctx, Node{
		PeerID: "peerB", NetworkUID: netB.UID, LastSeen: now,
		EgressCIDRs: []string{"192.168.1.0/24"}, ProxyEnabled: true, ProxyProtocol: "test-proxy",
	}); err != nil {
		t.Fatalf("PutNode(same egress in other network): %v", err)
	}
	if nodes, err := s.ListNodes(ctx); err != nil || len(nodes) != 2 {
		t.Fatalf("ListNodes = %+v, %v", nodes, err)
	}
	if err := s.DeleteNode(ctx, "peerB"); err != nil {
		t.Fatalf("DeleteNode(peerB): %v", err)
	}
	revBase, _ := s.Revision(ctx)
	expired, err := s.ExpireNodes(ctx, later.Add(time.Second))
	if err != nil {
		t.Fatalf("ExpireNodes: %v", err)
	}
	if len(expired) != 1 || expired[0] != "peerA" {
		t.Fatalf("expired = %v, want [peerA]", expired)
	}
	if rev4, _ := s.Revision(ctx); rev4 != revBase+1 {
		t.Fatalf("revision after expire = %d, want %d", rev4, revBase+1)
	}
	if _, err := s.GetNode(ctx, "peerA"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expired node still present: %v", err)
	}
	rev5, _ := s.Revision(ctx)
	expired, err = s.ExpireNodes(ctx, time.Now().Add(time.Hour))
	if err != nil || len(expired) != 0 {
		t.Fatalf("ExpireNodes(no-op) = %v, %v", expired, err)
	}
	if rev6, _ := s.Revision(ctx); rev6 != rev5 {
		t.Fatal("empty expire must not bump revision")
	}
	rev7, err := s.PutNode(ctx, n)
	if err != nil || rev7 != rev5+1 {
		t.Fatalf("re-register after expire: rev=%d err=%v, want %d", rev7, err, rev5+1)
	}

	// —— 中继 ——
	relayA := Relay{PeerID: "relayA", Addrs: []string{"/ip4/203.0.113.9/udp/4001/quic-v1"}, Region: "test", MaxReservations: 10, LastSeen: now}
	relayB := Relay{PeerID: "relayB", Addrs: []string{"/ip4/203.0.113.10/udp/4001/quic-v1"}, Region: "test", MaxReservations: 20, LastSeen: later}
	if err := s.PutRelay(ctx, relayA); err != nil {
		t.Fatalf("PutRelay: %v", err)
	}
	if err := s.PutRelay(ctx, relayB); err != nil {
		t.Fatalf("PutRelay: %v", err)
	}
	relays, err := s.ListRelays(ctx)
	if err != nil || len(relays) != 2 || relays[0].PeerID != "relayA" || relays[1].PeerID != "relayB" {
		t.Fatalf("ListRelays = %+v, %v", relays, err)
	}
	if relays[0].Region != "test" || relays[0].MaxReservations != 10 || len(relays[0].Addrs) != 1 {
		t.Fatalf("relayA fields = %+v", relays[0])
	}
	if err := s.PutRelay(ctx, relayA); err != nil {
		t.Fatalf("PutRelay(renew): %v", err)
	}
	if revAfterRelay, _ := s.Revision(ctx); revAfterRelay != rev7 {
		t.Fatalf("relay ops must not bump revision: %d -> %d", rev7, revAfterRelay)
	}
	expiredRelays, err := s.ExpireRelays(ctx, now.Add(30*time.Second))
	if err != nil || len(expiredRelays) != 1 || expiredRelays[0] != "relayA" {
		t.Fatalf("ExpireRelays = %v, %v", expiredRelays, err)
	}
	expiredRelays, err = s.ExpireRelays(ctx, later.Add(time.Minute))
	if err != nil || len(expiredRelays) != 1 || expiredRelays[0] != "relayB" {
		t.Fatalf("ExpireRelays(all) = %v, %v", expiredRelays, err)
	}

	// —— 目标型代理 ACL ——
	revBeforeACL, _ := s.Revision(ctx)
	r1, revACL, err := s.PutProxyACL(ctx, proxyacl.Rule{
		NetworkUID: netA.UID, DestCIDR: "192.168.2.10/24", Protocol: proxyacl.ProtocolTCP,
		Ports: "80,443", Enabled: true,
	})
	if err != nil || r1.ID == 0 {
		t.Fatalf("PutProxyACL(insert) = %+v, %v", r1, err)
	}
	if r1.DestCIDR != "192.168.2.0/24" {
		t.Fatalf("dest CIDR not normalized: %q", r1.DestCIDR)
	}
	if revACL != revBeforeACL+1 {
		t.Fatalf("revision after PutProxyACL = %d, want %d", revACL, revBeforeACL+1)
	}
	r2, _, err := s.PutProxyACL(ctx, proxyacl.Rule{
		NetworkUID: netB.UID, DestCIDR: "10.0.0.0/8", Protocol: proxyacl.ProtocolUDP, Enabled: true,
	})
	if err != nil || r2.ID == r1.ID {
		t.Fatalf("PutProxyACL(second) = %+v, %v", r2, err)
	}
	r1.Protocol = proxyacl.ProtocolUDP
	r1.Ports = "53"
	r1.Enabled = false
	updated, _, err := s.PutProxyACL(ctx, r1)
	if err != nil || updated.Protocol != proxyacl.ProtocolUDP || updated.Enabled {
		t.Fatalf("PutProxyACL(update) = %+v, %v", updated, err)
	}
	if _, _, err := s.PutProxyACL(ctx, proxyacl.Rule{ID: 9999, DestCIDR: "10.0.0.0/8", Protocol: proxyacl.ProtocolTCP}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("PutProxyACL(update missing) err = %v, want ErrNotFound", err)
	}
	rules, err := s.ListProxyACL(ctx)
	if err != nil || len(rules) != 2 {
		t.Fatalf("ListProxyACL = %+v, %v", rules, err)
	}
	if rules[0].Protocol != proxyacl.ProtocolUDP || rules[0].Ports != "53" || rules[0].NetworkUID != netA.UID || rules[0].Enabled {
		t.Fatalf("updated rule mismatch: %+v", rules[0])
	}
	revBeforeDel, _ := s.Revision(ctx)
	revDel, err := s.DeleteProxyACL(ctx, r2.ID)
	if err != nil || revDel != revBeforeDel+1 {
		t.Fatalf("DeleteProxyACL = %d, %v", revDel, err)
	}
	if _, err := s.DeleteProxyACL(ctx, r2.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("DeleteProxyACL(missing) err = %v, want ErrNotFound", err)
	}

	// —— 客户端设备 ——
	d1, err := s.CreateClientDevice(ctx, ClientDevice{UserID: aliceID, PeerID: "device-a", Name: "laptop", Platform: "linux"})
	if err != nil || d1.ID == 0 || d1.Status != ClientDeviceActive {
		t.Fatalf("CreateClientDevice = %+v, %v", d1, err)
	}
	d1again, err := s.CreateClientDevice(ctx, ClientDevice{UserID: aliceID, PeerID: "device-a", Name: "laptop-2", Platform: "linux"})
	if err != nil || d1again.ID != d1.ID || d1again.Name != "laptop-2" {
		t.Fatalf("CreateClientDevice(update) = %+v, %v", d1again, err)
	}
	if _, err := s.CreateClientDevice(ctx, ClientDevice{UserID: bobID, PeerID: "device-a"}); !errors.Is(err, ErrExists) {
		t.Fatalf("CreateClientDevice(other user) err = %v, want ErrExists", err)
	}
	if got, err := s.GetClientDeviceByPeer(ctx, "device-a"); err != nil || got.ID != d1.ID {
		t.Fatalf("GetClientDeviceByPeer = %+v, %v", got, err)
	}
	if err := s.TouchClientDevice(ctx, d1.ID, later); err != nil {
		t.Fatalf("TouchClientDevice: %v", err)
	}
	epoch, err := s.RevokeClientDevice(ctx, d1.ID)
	if err != nil || epoch != 1 {
		t.Fatalf("RevokeClientDevice = %d, %v", epoch, err)
	}
	if _, err := s.RevokeClientDevice(ctx, d1.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("RevokeClientDevice(again) err = %v, want ErrNotFound", err)
	}
	if _, err := s.CreateClientDevice(ctx, ClientDevice{UserID: aliceID, PeerID: "device-a"}); !errors.Is(err, ErrDeviceRevoked) {
		t.Fatalf("CreateClientDevice(revoked) err = %v, want ErrDeviceRevoked", err)
	}
	if ids, err := s.ListRevokedDeviceIDs(ctx); err != nil || len(ids) != 1 || ids[0] != d1.ID {
		t.Fatalf("ListRevokedDeviceIDs = %v, %v", ids, err)
	}
	if got, err := s.RevocationEpoch(ctx); err != nil || got != 1 {
		t.Fatalf("RevocationEpoch = %d, %v", got, err)
	}
	if devices, err := s.ListClientDevices(ctx); err != nil || len(devices) != 1 || devices[0].Status != ClientDeviceRevoked {
		t.Fatalf("ListClientDevices = %+v, %v", devices, err)
	}

	// —— enroll token 与 known_peers ——
	hashA := sha256.Sum256([]byte("tp-enr-aaa"))
	if err := s.CreateToken(ctx, Token{ID: "tok-1", NetworkUID: netA.UID, CreatedBy: aliceID, ExpiresAt: now.Add(time.Hour), UsesLeft: 2, CreatedAt: now}, hashA[:]); err != nil {
		t.Fatalf("CreateToken: %v", err)
	}
	if err := s.CreateToken(ctx, Token{ID: "tok-1", NetworkUID: netA.UID, ExpiresAt: now.Add(time.Hour), UsesLeft: 1}, hashA[:]); !errors.Is(err, ErrExists) {
		t.Fatalf("CreateToken(dup id) err = %v, want ErrExists", err)
	}
	if toks, err := s.ListTokens(ctx); err != nil || len(toks) != 1 || toks[0].ID != "tok-1" || toks[0].UsesLeft != 2 || toks[0].NetworkUID != netA.UID || toks[0].CreatedBy != aliceID {
		t.Fatalf("ListTokens = %+v, %v", toks, err)
	}
	pre, err := s.GetTokenByHash(ctx, hashA[:])
	if err != nil || pre.ID != "tok-1" || pre.UsesLeft != 2 || pre.NetworkUID != netA.UID || pre.CreatedBy != aliceID {
		t.Fatalf("GetTokenByHash = %+v, %v（须不消费）", pre, err)
	}
	got1, err := s.ConsumeToken(ctx, hashA[:], "peer1", now)
	if err != nil || got1.UsesLeft != 1 || len(got1.UsedBy) != 1 || got1.UsedBy[0] != "peer1" || got1.CreatedBy != aliceID {
		t.Fatalf("ConsumeToken#1 = %+v, %v", got1, err)
	}
	got2, err := s.ConsumeToken(ctx, hashA[:], "peer2", now)
	if err != nil || got2.UsesLeft != 0 || len(got2.UsedBy) != 2 {
		t.Fatalf("ConsumeToken#2 = %+v, %v", got2, err)
	}
	if _, err := s.ConsumeToken(ctx, hashA[:], "peer3", now); !errors.Is(err, ErrTokenExhausted) {
		t.Fatalf("ConsumeToken(exhausted) err = %v, want ErrTokenExhausted", err)
	}
	hashB := sha256.Sum256([]byte("tp-enr-bbb"))
	if err := s.CreateToken(ctx, Token{ID: "tok-2", NetworkUID: netA.UID, ExpiresAt: now.Add(-time.Minute), UsesLeft: 1, CreatedAt: now}, hashB[:]); err != nil {
		t.Fatalf("CreateToken(expired): %v", err)
	}
	if _, err := s.ConsumeToken(ctx, hashB[:], "peer1", now); !errors.Is(err, ErrTokenExpired) {
		t.Fatalf("ConsumeToken(expired) err = %v, want ErrTokenExpired", err)
	}
	hashC := sha256.Sum256([]byte("tp-enr-ccc"))
	if _, err := s.ConsumeToken(ctx, hashC[:], "peer1", now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("ConsumeToken(unknown) err = %v, want ErrNotFound", err)
	}
	if _, err := s.GetTokenByHash(ctx, hashC[:]); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetTokenByHash(unknown) err = %v, want ErrNotFound", err)
	}
	if err := s.DeleteToken(ctx, "tok-1"); err != nil {
		t.Fatalf("DeleteToken: %v", err)
	}
	if _, err := s.ConsumeToken(ctx, hashA[:], "peer4", now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("ConsumeToken(revoked) err = %v, want ErrNotFound", err)
	}
	if err := s.DeleteToken(ctx, "tok-1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("DeleteToken(again) err = %v, want ErrNotFound", err)
	}

	if err := s.PutKnownPeer(ctx, KnownPeer{PeerID: "peerK", NetworkUID: netA.UID, FirstEnrolledAt: now}); err != nil {
		t.Fatalf("PutKnownPeer: %v", err)
	}
	if err := s.PutKnownPeer(ctx, KnownPeer{PeerID: "peerK", NetworkUID: netA.UID, FirstEnrolledAt: later}); err != nil {
		t.Fatalf("PutKnownPeer(re): %v", err)
	}
	k, err := s.GetKnownPeer(ctx, "peerK")
	if err != nil || k.NetworkUID != netA.UID || !k.FirstEnrolledAt.Equal(now) {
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

	// DeleteNode（吊销）：删除节点与路由并递增 revision。
	revBeforeDelNode, _ := s.Revision(ctx)
	if err := s.DeleteNode(ctx, "peerA"); err != nil {
		t.Fatalf("DeleteNode: %v", err)
	}
	revAfterDelNode, _ := s.Revision(ctx)
	if revAfterDelNode != revBeforeDelNode+1 {
		t.Fatalf("revision after DeleteNode = %d, want %d", revAfterDelNode, revBeforeDelNode+1)
	}
	if err := s.DeleteNode(ctx, "peerA"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("DeleteNode(again) err = %v, want ErrNotFound", err)
	}

	// —— 网络默认配置 / 节点覆盖 / 中继配置 ——
	if _, err := s.UpdateNetworkConfig(ctx, 9999, SystemDefaultConfig()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("UpdateNetworkConfig(ghost) err = %v, want ErrNotFound", err)
	}
	cfg := SystemDefaultConfig()
	cfg.RenewIntervalSec = 7
	cfg.EgressCIDRs = []string{"10.9.0.0/16"}
	revCfg, err := s.UpdateNetworkConfig(ctx, netA.UID, cfg)
	if err != nil || revCfg != 1 {
		t.Fatalf("UpdateNetworkConfig = %d, %v", revCfg, err)
	}
	revCfg2, err := s.UpdateNetworkConfig(ctx, netA.UID, cfg)
	if err != nil || revCfg2 != 2 {
		t.Fatalf("UpdateNetworkConfig#2 = %d, %v", revCfg2, err)
	}
	gotNet, err := s.GetNetworkByUID(ctx, netA.UID)
	if err != nil || gotNet.DefaultConfig.RenewIntervalSec != 7 || gotNet.ConfigRevision != 2 || len(gotNet.DefaultConfig.EgressCIDRs) != 1 {
		t.Fatalf("GetNetwork cfg = %+v, %v", gotNet, err)
	}
	if _, _, err := s.GetNodeConfig(ctx, "peer-cfg"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetNodeConfig(absent) err = %v, want ErrNotFound", err)
	}
	irt := uint32(33)
	ov := NodeConfigOverride{EgressCIDRs: []string{"172.16.0.0/24"}, RenewIntervalSec: &irt}
	revN, err := s.PutNodeConfig(ctx, "peer-cfg", netA.UID, ov)
	if err != nil || revN != 1 {
		t.Fatalf("PutNodeConfig = %d, %v", revN, err)
	}
	revN2, err := s.PutNodeConfig(ctx, "peer-cfg", netA.UID, ov)
	if err != nil || revN2 != 2 {
		t.Fatalf("PutNodeConfig#2 = %d, %v", revN2, err)
	}
	gotOv, gotRev, err := s.GetNodeConfig(ctx, "peer-cfg")
	if err != nil || gotRev != 2 || gotOv.RenewIntervalSec == nil || *gotOv.RenewIntervalSec != 33 || len(gotOv.EgressCIDRs) != 1 {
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
	if err != nil || rc.MaxReservations != 4096 || rc.Region != "default" ||
		rc.CircuitDurationSec != 0 || rc.CircuitDataBytes != 0 {
		t.Fatalf("GetRelayConfig default = %+v, %v", rc, err)
	}
	if err := s.UpdateRelayConfig(ctx, RelayConfig{Region: "sh-1", MaxReservations: 8, CircuitDurationSec: 60, CircuitDataBytes: 1 << 20}); err != nil {
		t.Fatalf("UpdateRelayConfig: %v", err)
	}
	rc, err = s.GetRelayConfig(ctx)
	if err != nil || rc.Region != "sh-1" || rc.MaxReservations != 8 || rc.CircuitDurationSec != 60 {
		t.Fatalf("GetRelayConfig = %+v, %v", rc, err)
	}

	// —— 删除网络级联：节点/令牌/known_peers/节点配置/ACL/成员随网络删除 ——
	netGC := mustCreateNetwork(t, s, "net-gc", aliceID)
	if err := s.AddNetworkMember(ctx, netGC.UID, bobID, aliceID); err != nil {
		t.Fatalf("AddNetworkMember(gc): %v", err)
	}
	if _, err := s.PutNode(ctx, Node{
		PeerID: "peer-cascade", NetworkUID: netGC.UID, LastSeen: now,
		EgressCIDRs: []string{"192.168.9.0/24"},
	}); err != nil {
		t.Fatalf("PutNode(cascade): %v", err)
	}
	hashD := sha256.Sum256([]byte("tp-enr-cascade"))
	if err := s.CreateToken(ctx, Token{ID: "tok-cascade", NetworkUID: netGC.UID, ExpiresAt: now.Add(time.Hour), UsesLeft: 1, CreatedAt: now}, hashD[:]); err != nil {
		t.Fatalf("CreateToken(cascade): %v", err)
	}
	if err := s.PutKnownPeer(ctx, KnownPeer{PeerID: "peer-cascade", NetworkUID: netGC.UID, FirstEnrolledAt: now}); err != nil {
		t.Fatalf("PutKnownPeer(cascade): %v", err)
	}
	if _, err := s.PutNodeConfig(ctx, "peer-cascade", netGC.UID, NodeConfigOverride{}); err != nil {
		t.Fatalf("PutNodeConfig(cascade): %v", err)
	}
	if _, _, err := s.PutProxyACL(ctx, proxyacl.Rule{NetworkUID: netGC.UID, DestCIDR: "10.0.0.0/8", Protocol: proxyacl.ProtocolTCP, Enabled: true}); err != nil {
		t.Fatalf("PutProxyACL(cascade): %v", err)
	}
	revBeforeNetDel, _ := s.Revision(ctx)
	if err := s.DeleteNetwork(ctx, netGC.UID); err != nil {
		t.Fatalf("DeleteNetwork: %v", err)
	}
	if revAfter, _ := s.Revision(ctx); revAfter != revBeforeNetDel+1 {
		t.Fatalf("DeleteNetwork must bump revision: %d -> %d", revBeforeNetDel, revAfter)
	}
	if _, err := s.GetNetworkByUID(ctx, netGC.UID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("network after delete: %v", err)
	}
	if _, err := s.GetNode(ctx, "peer-cascade"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("node after network delete: %v", err)
	}
	if _, err := s.GetKnownPeer(ctx, "peer-cascade"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("known peer after network delete: %v", err)
	}
	if _, _, err := s.GetNodeConfig(ctx, "peer-cascade"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("node config after network delete: %v", err)
	}
	if toks, _ := s.ListTokens(ctx); len(toks) != 1 || toks[0].ID != "tok-2" {
		t.Fatalf("tokens after network delete = %+v", toks)
	}
	if rules, _ := s.ListProxyACL(ctx); len(rules) != 1 || rules[0].NetworkUID != netA.UID {
		t.Fatalf("proxy acl after network delete = %+v", rules)
	}
	if _, err := s.GetNetworkMember(ctx, netGC.UID, bobID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("member after network delete: %v", err)
	}
	if err := s.DeleteNetwork(ctx, netGC.UID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("DeleteNetwork(again) err = %v, want ErrNotFound", err)
	}

	// 审计：共享实现上至少能追加并校验单链。
	if err := s.AppendAudit(ctx, AuditEvent{Actor: "tester", Roles: []string{"admin"}, Action: "test"}); err != nil {
		t.Fatalf("AppendAudit: %v", err)
	}
	if breaks, err := s.VerifyAudit(ctx); err != nil || len(breaks) != 0 {
		t.Fatalf("VerifyAudit = %+v, %v", breaks, err)
	}
}

// testLastAdminConcurrent 验证并发禁用/降级不会移除所有启用的 admin。
// 调用方须提供只含测试用户的干净 Store（当前启用 admin 恰好两个）。
func testLastAdminConcurrent(t *testing.T, s Store) {
	t.Helper()
	ctx := context.Background()
	a, err := s.CreateUser(ctx, User{Username: "adm-a", Role: UserRoleAdmin})
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.CreateUser(ctx, User{Username: "adm-b", Role: UserRoleAdmin})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 8; i++ {
		// 每轮从"恰好两个启用 admin"开始。
		if err := s.SetUserDisabled(ctx, a, false); err != nil {
			t.Fatal(err)
		}
		if err := s.SetUserRole(ctx, a, UserRoleAdmin); err != nil {
			t.Fatal(err)
		}
		if err := s.SetUserDisabled(ctx, b, false); err != nil {
			t.Fatal(err)
		}
		if err := s.SetUserRole(ctx, b, UserRoleAdmin); err != nil {
			t.Fatal(err)
		}

		start := make(chan struct{})
		var wg sync.WaitGroup
		var errA, errB error
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			errA = s.SetUserDisabled(ctx, a, true)
		}()
		go func() {
			defer wg.Done()
			<-start
			errB = s.SetUserDisabled(ctx, b, true)
		}()
		close(start)
		wg.Wait()

		if (errA == nil) == (errB == nil) {
			t.Fatalf("iteration %d: disable a=%v b=%v, want exactly one success", i, errA, errB)
		}
		if n, err := s.CountEnabledAdmins(ctx); err != nil || n != 1 {
			t.Fatalf("iteration %d: enabled admins = %d, %v, want 1", i, n, err)
		}
	}

	// 并发禁用 vs 降级：同样只允许一个成功。
	if err := s.SetUserDisabled(ctx, a, false); err != nil {
		t.Fatal(err)
	}
	if err := s.SetUserRole(ctx, a, UserRoleAdmin); err != nil {
		t.Fatal(err)
	}
	if err := s.SetUserDisabled(ctx, b, false); err != nil {
		t.Fatal(err)
	}
	if err := s.SetUserRole(ctx, b, UserRoleAdmin); err != nil {
		t.Fatal(err)
	}
	start := make(chan struct{})
	var wg sync.WaitGroup
	var errDisable, errDemote error
	wg.Add(2)
	go func() {
		defer wg.Done()
		<-start
		errDisable = s.SetUserDisabled(ctx, a, true)
	}()
	go func() {
		defer wg.Done()
		<-start
		errDemote = s.SetUserRole(ctx, b, UserRoleUser)
	}()
	close(start)
	wg.Wait()
	if (errDisable == nil) == (errDemote == nil) {
		t.Fatalf("disable=%v demote=%v, want exactly one success", errDisable, errDemote)
	}
	if n, err := s.CountEnabledAdmins(ctx); err != nil || n != 1 {
		t.Fatalf("enabled admins = %d, %v, want 1", n, err)
	}
}

func TestTokenConsumeAtomic(t *testing.T) {
	s := NewMem()
	ctx := context.Background()
	ownerID, err := s.CreateUser(ctx, User{Username: "atomic-owner"})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.CreateNetwork(ctx, Network{ID: "net-atomic", OwnerUserID: ownerID}); err != nil {
		t.Fatal(err)
	}
	net, err := s.GetNetworkByID(ctx, "net-atomic")
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256([]byte("tp-enr-concurrent"))
	if err := s.CreateToken(ctx, Token{ID: "tok-c", NetworkUID: net.UID, ExpiresAt: time.Now().Add(time.Hour), UsesLeft: 10, CreatedAt: time.Now()}, hash[:]); err != nil {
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
