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

	// —— 用户 ——
	aliceID, err := s.CreateUser(ctx, User{
		Username: "alice", Email: "Alice@Example.COM", DisplayName: "Alice",
		PasswordHash: "hash-a", CreatedAt: now,
	})
	if err != nil || aliceID == 0 {
		t.Fatalf("CreateUser = %d, %v", aliceID, err)
	}
	bobID, err := s.CreateUser(ctx, User{Username: "bob", Email: "bob@example.com"})
	if err != nil || bobID == 0 {
		t.Fatalf("CreateUser(bob) = %d, %v", bobID, err)
	}
	carolID, err := s.CreateUser(ctx, User{Username: "carol"})
	if err != nil {
		t.Fatalf("CreateUser(carol): %v", err)
	}
	if _, err := s.CreateUser(ctx, User{Username: "alice", Email: "other@example.com"}); !errors.Is(err, ErrExists) {
		t.Fatalf("CreateUser(dup username) err = %v, want ErrExists", err)
	}
	if _, err := s.CreateUser(ctx, User{Username: "alice2", Email: "ALICE@example.com"}); !errors.Is(err, ErrExists) {
		t.Fatalf("CreateUser(dup email case-insensitive) err = %v, want ErrExists", err)
	}
	if _, err := s.CreateUser(ctx, User{}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("CreateUser(empty username) err = %v, want ErrInvalidArgument", err)
	}
	alice, err := s.GetUserByID(ctx, aliceID)
	if err != nil || alice.Username != "alice" || alice.Email != "alice@example.com" || alice.PasswordHash != "hash-a" || !alice.CreatedAt.Equal(now) {
		t.Fatalf("GetUserByID = %+v, %v", alice, err)
	}
	if u, err := s.GetUserByUsernameOrEmail(ctx, "ALICE@EXAMPLE.COM"); err != nil || u.ID != aliceID {
		t.Fatalf("GetUserByUsernameOrEmail(email) = %+v, %v", u, err)
	}
	if u, err := s.GetUserByUsernameOrEmail(ctx, "bob"); err != nil || u.ID != bobID {
		t.Fatalf("GetUserByUsernameOrEmail(username) = %+v, %v", u, err)
	}
	if _, err := s.GetUserByUsernameOrEmail(ctx, "ghost"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetUserByUsernameOrEmail(absent) err = %v, want ErrNotFound", err)
	}
	if err := s.SetUserPasswordHash(ctx, aliceID, "hash-a2"); err != nil {
		t.Fatalf("SetUserPasswordHash: %v", err)
	}
	if err := s.SetUserEmailVerified(ctx, aliceID, true); err != nil {
		t.Fatalf("SetUserEmailVerified: %v", err)
	}
	if err := s.SetUserMustChangePassword(ctx, aliceID, true); err != nil {
		t.Fatalf("SetUserMustChangePassword: %v", err)
	}
	if err := s.SetUserTOTP(ctx, aliceID, true, "secret"); err != nil {
		t.Fatalf("SetUserTOTP: %v", err)
	}
	loginAt := now.Add(time.Minute)
	if err := s.TouchUserLogin(ctx, aliceID, loginAt); err != nil {
		t.Fatalf("TouchUserLogin: %v", err)
	}
	alice, _ = s.GetUserByID(ctx, aliceID)
	if alice.PasswordHash != "hash-a2" || !alice.EmailVerified || !alice.MustChangePassword ||
		!alice.TOTPEnabled || alice.TOTPSecret != "secret" || !alice.LastLoginAt.Equal(loginAt) {
		t.Fatalf("user setters = %+v", alice)
	}
	if err := s.SetUserDisabled(ctx, bobID, true); err != nil {
		t.Fatalf("SetUserDisabled: %v", err)
	}
	if u, _ := s.GetUserByID(ctx, bobID); !u.Disabled {
		t.Fatalf("user disabled flag = %+v", u)
	}
	if err := s.SetUserTOTP(ctx, 9999, false, ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("SetUserTOTP(absent) err = %v, want ErrNotFound", err)
	}
	if users, err := s.ListUsers(ctx); err != nil || len(users) != 3 {
		t.Fatalf("ListUsers = %+v, %v", users, err)
	}

	// —— 用户令牌（单次消费 + 同类旧令牌失效）——
	verifyHash1 := sha256.Sum256([]byte("verify-1"))
	if err := s.CreateUserToken(ctx, UserToken{UserID: aliceID, Kind: UserTokenVerifyEmail, ExpiresAt: now.Add(time.Hour), CreatedAt: now}, verifyHash1[:]); err != nil {
		t.Fatalf("CreateUserToken: %v", err)
	}
	if uid, err := s.ConsumeUserToken(ctx, UserTokenVerifyEmail, verifyHash1[:], now); err != nil || uid != aliceID {
		t.Fatalf("ConsumeUserToken = %d, %v", uid, err)
	}
	if _, err := s.ConsumeUserToken(ctx, UserTokenVerifyEmail, verifyHash1[:], now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("ConsumeUserToken(reuse) err = %v, want ErrNotFound", err)
	}
	verifyHash2 := sha256.Sum256([]byte("verify-2"))
	verifyHash3 := sha256.Sum256([]byte("verify-3"))
	if err := s.CreateUserToken(ctx, UserToken{UserID: aliceID, Kind: UserTokenVerifyEmail, ExpiresAt: now.Add(time.Hour)}, verifyHash2[:]); err != nil {
		t.Fatalf("CreateUserToken#2: %v", err)
	}
	if err := s.CreateUserToken(ctx, UserToken{UserID: aliceID, Kind: UserTokenVerifyEmail, ExpiresAt: now.Add(time.Hour)}, verifyHash3[:]); err != nil {
		t.Fatalf("CreateUserToken#3: %v", err)
	}
	if _, err := s.ConsumeUserToken(ctx, UserTokenVerifyEmail, verifyHash2[:], now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("older verify token should be invalidated: err = %v", err)
	}
	resetHash := sha256.Sum256([]byte("reset-1"))
	if err := s.CreateUserToken(ctx, UserToken{UserID: aliceID, Kind: UserTokenResetPassword, ExpiresAt: now.Add(time.Hour)}, resetHash[:]); err != nil {
		t.Fatalf("CreateUserToken(reset): %v", err)
	}
	if _, err := s.ConsumeUserToken(ctx, UserTokenVerifyEmail, resetHash[:], now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("wrong kind err = %v, want ErrNotFound", err)
	}
	if uid, err := s.ConsumeUserToken(ctx, UserTokenResetPassword, resetHash[:], now); err != nil || uid != aliceID {
		t.Fatalf("ConsumeUserToken(reset) = %d, %v", uid, err)
	}
	expiredHash := sha256.Sum256([]byte("expired"))
	if err := s.CreateUserToken(ctx, UserToken{UserID: aliceID, Kind: UserTokenVerifyEmail, ExpiresAt: now.Add(-time.Minute)}, expiredHash[:]); err != nil {
		t.Fatalf("CreateUserToken(expired): %v", err)
	}
	if _, err := s.ConsumeUserToken(ctx, UserTokenVerifyEmail, expiredHash[:], now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expired user token err = %v, want ErrNotFound", err)
	}
	if err := s.DeleteUserTokens(ctx, aliceID, UserTokenVerifyEmail); err != nil {
		t.Fatalf("DeleteUserTokens: %v", err)
	}
	if _, err := s.ConsumeUserToken(ctx, UserTokenVerifyEmail, verifyHash3[:], now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted user token err = %v, want ErrNotFound", err)
	}
	if err := s.CreateUserToken(ctx, UserToken{UserID: 9999, Kind: UserTokenVerifyEmail, ExpiresAt: now.Add(time.Hour)}, []byte("x")); !errors.Is(err, ErrNotFound) {
		t.Fatalf("CreateUserToken(absent user) err = %v, want ErrNotFound", err)
	}

	// —— 团队与唯一 owner ——
	teamAID, err := s.CreateTeamWithOwner(ctx, Team{
		Slug: "team-a", Name: "Team A", Kind: TeamOrg, CreatedBy: aliceID, CreatedAt: now,
	}, aliceID)
	if err != nil || teamAID == 0 {
		t.Fatalf("CreateTeamWithOwner = %d, %v", teamAID, err)
	}
	if _, err := s.CreateTeamWithOwner(ctx, Team{Slug: "team-a", Name: "dup"}, aliceID); !errors.Is(err, ErrExists) {
		t.Fatalf("CreateTeamWithOwner(dup slug) err = %v, want ErrExists", err)
	}
	if _, err := s.CreateTeamWithOwner(ctx, Team{Slug: "team-disabled"}, bobID); !errors.Is(err, ErrUserDisabled) {
		t.Fatalf("CreateTeamWithOwner(disabled owner) err = %v, want ErrUserDisabled", err)
	}
	if err := s.SetUserDisabled(ctx, bobID, false); err != nil {
		t.Fatalf("SetUserDisabled(false): %v", err)
	}
	teamBID, err := s.CreateTeamWithOwner(ctx, Team{Slug: "team-b", Name: "Team B", Kind: TeamOrg}, bobID)
	if err != nil {
		t.Fatalf("CreateTeamWithOwner(team-b): %v", err)
	}
	teamB, err := s.GetTeam(ctx, teamBID)
	if err != nil || teamB.Slug != "team-b" || teamB.Kind != TeamOrg {
		t.Fatalf("GetTeam = %+v, %v", teamB, err)
	}
	teamA, err := s.GetTeam(ctx, teamAID)
	if err != nil || teamA.Name != "Team A" || teamA.CreatedBy != aliceID || !teamA.CreatedAt.Equal(now) {
		t.Fatalf("GetTeam(A) = %+v, %v", teamA, err)
	}
	if _, err := s.GetTeam(ctx, 9999); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetTeam(absent) err = %v, want ErrNotFound", err)
	}
	if teams, err := s.ListTeamsForUser(ctx, aliceID); err != nil || len(teams) != 1 || teams[0].ID != teamAID {
		t.Fatalf("ListTeamsForUser(alice) = %+v, %v", teams, err)
	}
	if n, err := s.CountUserTeams(ctx, aliceID); err != nil || n != 1 {
		t.Fatalf("CountUserTeams(alice) = %d, %v", n, err)
	}
	if n, err := s.CountTeamMembers(ctx, teamAID); err != nil || n != 1 {
		t.Fatalf("CountTeamMembers(A) = %d, %v", n, err)
	}
	owner, err := s.GetTeamMember(ctx, teamAID, aliceID)
	if err != nil || owner.Role != RoleOwner {
		t.Fatalf("GetTeamMember(owner) = %+v, %v", owner, err)
	}
	if err := s.SetTeamMemberRole(ctx, teamAID, aliceID, RoleAdmin); !errors.Is(err, ErrOwnerImmutable) {
		t.Fatalf("SetTeamMemberRole(owner) err = %v, want ErrOwnerImmutable", err)
	}
	if err := s.AddTeamMember(ctx, teamAID, bobID, RoleAdmin); err != nil {
		t.Fatalf("AddTeamMember: %v", err)
	}
	if err := s.AddTeamMember(ctx, teamAID, bobID, RoleViewer); !errors.Is(err, ErrExists) {
		t.Fatalf("AddTeamMember(dup) err = %v, want ErrExists", err)
	}
	if err := s.AddTeamMember(ctx, teamAID, carolID, RoleOwner); !errors.Is(err, ErrOwnerImmutable) {
		t.Fatalf("AddTeamMember(owner) err = %v, want ErrOwnerImmutable", err)
	}
	if err := s.AddTeamMember(ctx, teamAID, carolID, RoleViewer); err != nil {
		t.Fatalf("AddTeamMember(carol): %v", err)
	}
	// 原子禁用：owner 不可禁用；非 owner 可禁用；缺失用户 ErrNotFound。
	if err := s.DisableUserIfNotOwner(ctx, aliceID); !errors.Is(err, ErrOwnerImmutable) {
		t.Fatalf("DisableUserIfNotOwner(owner) err = %v, want ErrOwnerImmutable", err)
	}
	if err := s.DisableUserIfNotOwner(ctx, 9999); !errors.Is(err, ErrNotFound) {
		t.Fatalf("DisableUserIfNotOwner(absent) err = %v, want ErrNotFound", err)
	}
	if err := s.DisableUserIfNotOwner(ctx, carolID); err != nil {
		t.Fatalf("DisableUserIfNotOwner(viewer): %v", err)
	}
	if u, _ := s.GetUserByID(ctx, carolID); !u.Disabled {
		t.Fatalf("carol not disabled: %+v", u)
	}
	if err := s.SetUserDisabled(ctx, carolID, false); err != nil {
		t.Fatalf("SetUserDisabled(carol,false): %v", err)
	}
	if err := s.SetTeamMemberRole(ctx, teamAID, bobID, RoleOperator); err != nil {
		t.Fatalf("SetTeamMemberRole(bob): %v", err)
	}
	if m, _ := s.GetTeamMember(ctx, teamAID, bobID); m.Role != RoleOperator {
		t.Fatalf("bob role = %+v", m)
	}
	if err := s.SetTeamMemberRole(ctx, teamAID, bobID, RoleOwner); !errors.Is(err, ErrOwnerImmutable) {
		t.Fatalf("SetTeamMemberRole(to owner) err = %v, want ErrOwnerImmutable", err)
	}
	if members, err := s.ListTeamMembers(ctx, teamAID); err != nil || len(members) != 3 {
		t.Fatalf("ListTeamMembers = %+v, %v", members, err)
	}
	if _, err := s.ListTeamMembers(ctx, 9999); !errors.Is(err, ErrNotFound) {
		t.Fatalf("ListTeamMembers(absent) err = %v, want ErrNotFound", err)
	}

	// 移交 owner：先降旧 owner、再升目标；任意时刻恰一个 owner。
	if err := s.TransferTeamOwner(ctx, teamAID, bobID); err != nil {
		t.Fatalf("TransferTeamOwner: %v", err)
	}
	aliceM, _ := s.GetTeamMember(ctx, teamAID, aliceID)
	bobM, _ := s.GetTeamMember(ctx, teamAID, bobID)
	if aliceM.Role != RoleAdmin || bobM.Role != RoleOwner {
		t.Fatalf("after transfer alice=%s bob=%s, want admin/owner", aliceM.Role, bobM.Role)
	}
	if err := s.SetTeamMemberRole(ctx, teamAID, bobID, RoleAdmin); !errors.Is(err, ErrOwnerImmutable) {
		t.Fatalf("SetTeamMemberRole(new owner) err = %v, want ErrOwnerImmutable", err)
	}
	if err := s.RemoveTeamMember(ctx, teamAID, bobID); !errors.Is(err, ErrOwnerImmutable) {
		t.Fatalf("RemoveTeamMember(owner) err = %v, want ErrOwnerImmutable", err)
	}
	// 移交后原 owner（alice，admin）可离开
	if err := s.RemoveTeamMember(ctx, teamAID, aliceID); err != nil {
		t.Fatalf("RemoveTeamMember(former owner): %v", err)
	}
	if err := s.RemoveTeamMember(ctx, teamAID, aliceID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("RemoveTeamMember(again) err = %v, want ErrNotFound", err)
	}
	// 并发移交：最终恰好 1 个 owner
	var wg sync.WaitGroup
	for _, target := range []uint64{bobID, carolID} {
		wg.Add(1)
		go func(target uint64) {
			defer wg.Done()
			_ = s.TransferTeamOwner(ctx, teamAID, target)
		}(target)
	}
	wg.Wait()
	members, _ := s.ListTeamMembers(ctx, teamAID)
	owners := 0
	for _, m := range members {
		if m.Role == RoleOwner {
			owners++
		}
	}
	if owners != 1 {
		t.Fatalf("owners after concurrent transfer = %d, want 1 (%+v)", owners, members)
	}
	ownersList, err := s.ListTeamOwners(ctx)
	if err != nil || len(ownersList) != 2 { // team-a + team-b
		t.Fatalf("ListTeamOwners = %+v, %v", ownersList, err)
	}
	if all, err := s.ListTeams(ctx); err != nil || len(all) != 2 {
		t.Fatalf("ListTeams = %+v, %v", all, err)
	}
	if err := s.UpdateTeam(ctx, teamAID, "Team A2"); err != nil {
		t.Fatalf("UpdateTeam: %v", err)
	}
	if teamA, _ := s.GetTeam(ctx, teamAID); teamA.Name != "Team A2" {
		t.Fatalf("team name after update = %+v", teamA)
	}

	// 组网 CRUD：slug 团队内唯一，跨团队可同名；内部按 UID。
	if err := s.CreateNetwork(ctx, Network{ID: "net-a", Name: "厂区A", TeamID: teamAID, CreatedAt: now}); err != nil {
		t.Fatalf("CreateNetwork: %v", err)
	}
	if err := s.CreateNetwork(ctx, Network{ID: "net-a", Name: "duplicate", TeamID: teamAID}); !errors.Is(err, ErrExists) {
		t.Fatalf("CreateNetwork(dup) err = %v, want ErrExists", err)
	}
	if err := s.CreateNetwork(ctx, Network{ID: "net-a", Name: "Team B net", TeamID: teamB.ID}); err != nil {
		t.Fatalf("CreateNetwork(same slug other team): %v", err)
	}
	if err := s.CreateNetwork(ctx, Network{ID: "net-x"}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("CreateNetwork(no team) err = %v, want ErrInvalidArgument", err)
	}
	netA, err := s.GetNetworkByTeamAndID(ctx, teamAID, "net-a")
	if err != nil || netA.UID == 0 || netA.Name != "厂区A" || netA.TeamID != teamAID || !netA.CreatedAt.Equal(now) {
		t.Fatalf("GetNetworkByTeamAndID = %+v, %v", netA, err)
	}
	if netA.DefaultConfig.RenewIntervalSec != 20 || !netA.DefaultConfig.MSSClamp || !netA.DefaultConfig.DatapathEnabled || netA.ConfigRevision != 0 {
		t.Fatalf("建网应种子系统默认配置: %+v", netA)
	}
	if got, err := s.GetNetworkByUID(ctx, netA.UID); err != nil || got.UID != netA.UID || got.ID != "net-a" {
		t.Fatalf("GetNetworkByUID = %+v, %v", got, err)
	}
	netB, err := s.GetNetworkByTeamAndID(ctx, teamB.ID, "net-a")
	if err != nil || netB.UID == netA.UID || netB.TeamID != teamB.ID {
		t.Fatalf("cross-team same slug = %+v, %v", netB, err)
	}
	if _, err := s.GetNetworkByTeamAndID(ctx, teamAID, "ghost"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetNetworkByTeamAndID(absent) err = %v, want ErrNotFound", err)
	}
	if _, err := s.GetNetworkByUID(ctx, 9999); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetNetworkByUID(absent) err = %v, want ErrNotFound", err)
	}
	if nets, err := s.ListNetworksByTeam(ctx, teamAID); err != nil || len(nets) != 1 || nets[0].UID != netA.UID {
		t.Fatalf("ListNetworksByTeam = %+v, %v", nets, err)
	}
	if nets, err := s.ListNetworks(ctx); err != nil || len(nets) != 2 {
		t.Fatalf("ListNetworks = %+v, %v", nets, err)
	}

	n := Node{
		PeerID:           "peerA",
		NetworkUID:       netA.UID,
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
	if got.Version != "test" || got.NetworkUID != netA.UID || len(got.Addrs) != 1 || len(got.Vnets) != 1 || got.Vnets[0].Cidr != "10.240.0.0/24" {
		t.Fatalf("GetNode roundtrip mismatch: %+v", got)
	}
	if !got.LastSeen.Equal(now) {
		t.Fatalf("LastSeen = %v, want %v", got.LastSeen, now)
	}

	routes, err := s.Routes(ctx)
	if err != nil {
		t.Fatalf("Routes: %v", err)
	}
	if len(routes) != 1 || routes[0].VnetCIDR != "10.240.0.0/24" || routes[0].Subnet != "192.168.1.0/24" || routes[0].PeerID != "peerA" || routes[0].NetworkUID != netA.UID {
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

	// 路由唯一性按 (network_uid, vnet_cidr)：不同网络可复用相同虚拟段。
	if _, err := s.PutNode(ctx, Node{
		PeerID: "peerB", NetworkUID: netB.UID, LastSeen: now,
		Vnets: []Vnet{{RealSubnet: "192.168.1.0/24", Cidr: "10.240.0.0/24", GatewayVIP: "10.240.0.1"}},
	}); err != nil {
		t.Fatalf("PutNode(same vnet in other network): %v", err)
	}
	if routes, _ := s.Routes(ctx); len(routes) != 2 {
		t.Fatalf("routes should allow same vnet cidr in different networks: %+v", routes)
	}
	if err := s.DeleteNode(ctx, "peerB"); err != nil {
		t.Fatalf("DeleteNode(peerB): %v", err)
	}
	// 恢复 revision 基准（DeleteNode 已 +1）
	revBase, _ := s.Revision(ctx)
	rev3 = revBase - 1

	expired, err := s.ExpireNodes(ctx, later.Add(time.Second))
	if err != nil {
		t.Fatalf("ExpireNodes: %v", err)
	}
	if len(expired) != 1 || expired[0] != "peerA" {
		t.Fatalf("expired = %v, want [peerA]", expired)
	}
	rev4, _ := s.Revision(ctx)
	if rev4 != revBase+1 {
		t.Fatalf("revision after expire = %d, want %d", rev4, revBase+1)
	}
	if _, err := s.GetNode(ctx, "peerA"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expired node still present: %v", err)
	}
	if routes, _ := s.Routes(ctx); len(routes) != 0 {
		t.Fatalf("routes not cleared after expire: %+v", routes)
	}
	_ = rev3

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
	r1, rev1, err := s.PutACL(ctx, acl.Rule{NetworkUID: netA.UID, SourceVNet: "10.240.1.0/24", DestVNet: "10.240.2.0/24", Protocol: "tcp", Ports: "80,443"})
	if err != nil || r1.ID == 0 {
		t.Fatalf("PutACL(insert) = %+v, %v", r1, err)
	}
	if rev1 != revBeforeACL+1 {
		t.Fatalf("revision after PutACL = %d, want %d", rev1, revBeforeACL+1)
	}
	r2, _, err := s.PutACL(ctx, acl.Rule{NetworkUID: netB.UID, SourceVNet: "10.240.2.0/24", DestVNet: "10.240.1.0/24", Protocol: "icmp"})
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
	if rules[0].Protocol != "udp" || rules[0].Ports != "53" || rules[0].NetworkUID != netA.UID {
		t.Fatalf("updated rule mismatch: %+v", rules[0])
	}
	if rules[1].NetworkUID != netB.UID {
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

	// —— C1 准入：enroll token（network_uid + created_by）与 known_peers ——

	hashA := sha256.Sum256([]byte("ol-enr-aaa"))
	if err := s.CreateToken(ctx, Token{ID: "tok-1", NetworkUID: netA.UID, CreatedBy: aliceID, ExpiresAt: now.Add(time.Hour), UsesLeft: 2, CreatedAt: now}, hashA[:]); err != nil {
		t.Fatalf("CreateToken: %v", err)
	}
	if err := s.CreateToken(ctx, Token{ID: "tok-1", NetworkUID: netA.UID, ExpiresAt: now.Add(time.Hour), UsesLeft: 1}, hashA[:]); !errors.Is(err, ErrExists) {
		t.Fatalf("CreateToken(dup id) err = %v, want ErrExists", err)
	}
	if toks, err := s.ListTokens(ctx); err != nil || len(toks) != 1 || toks[0].ID != "tok-1" || toks[0].UsesLeft != 2 || toks[0].NetworkUID != netA.UID || toks[0].CreatedBy != aliceID {
		t.Fatalf("ListTokens = %+v, %v", toks, err)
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

	hashB := sha256.Sum256([]byte("ol-enr-bbb"))
	if err := s.CreateToken(ctx, Token{ID: "tok-2", NetworkUID: netA.UID, ExpiresAt: now.Add(-time.Minute), UsesLeft: 1, CreatedAt: now}, hashB[:]); err != nil {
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

	if _, err := s.UpdateNetworkConfig(ctx, 9999, SystemDefaultConfig()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("UpdateNetworkConfig(ghost) err = %v, want ErrNotFound", err)
	}
	cfg := SystemDefaultConfig()
	cfg.RenewIntervalSec = 7
	cfg.ReachableSubnets = []string{"10.9.0.0/16"}
	revCfg, err := s.UpdateNetworkConfig(ctx, netA.UID, cfg)
	if err != nil || revCfg != 1 {
		t.Fatalf("UpdateNetworkConfig = %d, %v", revCfg, err)
	}
	revCfg2, err := s.UpdateNetworkConfig(ctx, netA.UID, cfg)
	if err != nil || revCfg2 != 2 {
		t.Fatalf("UpdateNetworkConfig#2 = %d, %v", revCfg2, err)
	}
	gotNet, err := s.GetNetworkByUID(ctx, netA.UID)
	if err != nil || gotNet.DefaultConfig.RenewIntervalSec != 7 || gotNet.ConfigRevision != 2 || len(gotNet.DefaultConfig.ReachableSubnets) != 1 {
		t.Fatalf("GetNetwork cfg = %+v, %v", gotNet, err)
	}

	if _, _, err := s.GetNodeConfig(ctx, "peer-cfg"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetNodeConfig(absent) err = %v, want ErrNotFound", err)
	}
	irt := uint32(33)
	ov := NodeConfigOverride{ReachableSubnets: []string{"172.16.0.0/24"}, RenewIntervalSec: &irt}
	revN, err := s.PutNodeConfig(ctx, "peer-cfg", netA.UID, ov)
	if err != nil || revN != 1 {
		t.Fatalf("PutNodeConfig = %d, %v", revN, err)
	}
	revN2, err := s.PutNodeConfig(ctx, "peer-cfg", netA.UID, ov)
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

	// —— 删除网络级联：节点/令牌/known_peers/节点配置/ACL 随网络删除 ——
	if _, err := s.PutNode(ctx, Node{
		PeerID: "peer-cascade", NetworkUID: netB.UID, LastSeen: now,
		Vnets: []Vnet{{RealSubnet: "192.168.9.0/24", Cidr: "10.240.9.0/24", GatewayVIP: "10.240.9.1"}},
	}); err != nil {
		t.Fatalf("PutNode(cascade): %v", err)
	}
	hashD := sha256.Sum256([]byte("ol-enr-cascade"))
	if err := s.CreateToken(ctx, Token{ID: "tok-cascade", NetworkUID: netB.UID, ExpiresAt: now.Add(time.Hour), UsesLeft: 1, CreatedAt: now}, hashD[:]); err != nil {
		t.Fatalf("CreateToken(cascade): %v", err)
	}
	if err := s.PutKnownPeer(ctx, KnownPeer{PeerID: "peer-cascade", NetworkUID: netB.UID, FirstEnrolledAt: now}); err != nil {
		t.Fatalf("PutKnownPeer(cascade): %v", err)
	}
	if _, err := s.PutNodeConfig(ctx, "peer-cascade", netB.UID, NodeConfigOverride{}); err != nil {
		t.Fatalf("PutNodeConfig(cascade): %v", err)
	}
	revBeforeNetDel, _ := s.Revision(ctx)
	if err := s.DeleteNetwork(ctx, netB.UID); err != nil {
		t.Fatalf("DeleteNetwork: %v", err)
	}
	if revAfter, _ := s.Revision(ctx); revAfter != revBeforeNetDel+1 {
		t.Fatalf("DeleteNetwork must bump revision: %d -> %d", revBeforeNetDel, revAfter)
	}
	if _, err := s.GetNetworkByUID(ctx, netB.UID); !errors.Is(err, ErrNotFound) {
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
	if toks, _ := s.ListTokens(ctx); len(toks) != 1 || toks[0].ID != "tok-2" { // 仅 net-a 的过期令牌
		t.Fatalf("tokens after network delete = %+v", toks)
	}
	if rules, _ := s.ListACL(ctx); len(rules) != 1 || rules[0].NetworkUID != netA.UID {
		t.Fatalf("acl after network delete = %+v", rules)
	}
	if err := s.DeleteNetwork(ctx, netB.UID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("DeleteNetwork(again) err = %v, want ErrNotFound", err)
	}

	// —— 团队删除：有网络时拒绝；删网后级联成员 ——
	if err := s.DeleteTeam(ctx, teamAID); !errors.Is(err, ErrNotEmpty) {
		t.Fatalf("DeleteTeam(with networks) err = %v, want ErrNotEmpty", err)
	}
	if err := s.DeleteNetwork(ctx, netA.UID); err != nil {
		t.Fatalf("DeleteNetwork(net-a): %v", err)
	}
	if toks, _ := s.ListTokens(ctx); len(toks) != 0 {
		t.Fatalf("tokens after net-a delete = %+v", toks)
	}
	if err := s.DeleteTeam(ctx, teamAID); err != nil {
		t.Fatalf("DeleteTeam: %v", err)
	}
	if _, err := s.GetTeam(ctx, teamAID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("team after delete: %v", err)
	}
	if _, err := s.GetTeamMember(ctx, teamAID, carolID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("membership after team delete: %v", err)
	}
	if err := s.DeleteTeam(ctx, teamB.ID); err != nil {
		t.Fatalf("DeleteTeam(team-b): %v", err)
	}
	if _, err := s.GetTeam(ctx, teamB.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("team-b after delete: %v", err)
	}
}

// testCappedLimits 验证 saas 硬上限的原子校验与离职回收辅助方法。
func testCappedLimits(t *testing.T, s Store) {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Millisecond)

	ownerID, err := s.CreateUser(ctx, User{Username: "cap-owner", Email: "cap-owner@example.com"})
	if err != nil {
		t.Fatal(err)
	}
	team1, err := s.CreateTeamWithOwnerCapped(ctx, Team{Slug: "cap-team-1", Name: "Cap 1", Kind: TeamOrg}, ownerID, 2)
	if err != nil {
		t.Fatalf("capped team #1: %v", err)
	}
	team2, err := s.CreateTeamWithOwnerCapped(ctx, Team{Slug: "cap-team-2", Name: "Cap 2", Kind: TeamOrg}, ownerID, 2)
	if err != nil {
		t.Fatalf("capped team #2: %v", err)
	}
	if _, err := s.CreateTeamWithOwnerCapped(ctx, Team{Slug: "cap-team-3", Name: "Cap 3", Kind: TeamOrg}, ownerID, 2); !errors.Is(err, ErrLimit) {
		t.Fatalf("capped team #3 err = %v, want ErrLimit", err)
	}

	if err := s.CreateNetworkCapped(ctx, Network{ID: "cap-net-1", TeamID: team1}, 2); err != nil {
		t.Fatalf("capped network #1: %v", err)
	}
	if err := s.CreateNetworkCapped(ctx, Network{ID: "cap-net-2", TeamID: team1}, 2); err != nil {
		t.Fatalf("capped network #2: %v", err)
	}
	if err := s.CreateNetworkCapped(ctx, Network{ID: "cap-net-3", TeamID: team1}, 2); !errors.Is(err, ErrLimit) {
		t.Fatalf("capped network #3 err = %v, want ErrLimit", err)
	}
	if err := s.CreateNetworkCapped(ctx, Network{ID: "cap-net-1", TeamID: team2}, 2); err != nil {
		t.Fatalf("cap is per-team: %v", err)
	}
	net1, err := s.GetNetworkByTeamAndID(ctx, team1, "cap-net-1")
	if err != nil {
		t.Fatal(err)
	}

	for i, id := range []string{"cap-tok-1", "cap-tok-2"} {
		hash := sha256.Sum256([]byte(id))
		if err := s.CreateTokenCapped(ctx, team1, Token{
			ID: id, NetworkUID: net1.UID, CreatedBy: ownerID,
			ExpiresAt: now.Add(time.Hour), UsesLeft: 1, CreatedAt: now.Add(time.Duration(i) * time.Second),
		}, hash[:], 2); err != nil {
			t.Fatalf("capped token %s: %v", id, err)
		}
	}
	hash := sha256.Sum256([]byte("cap-tok-3"))
	if err := s.CreateTokenCapped(ctx, team1, Token{
		ID: "cap-tok-3", NetworkUID: net1.UID, ExpiresAt: now.Add(time.Hour), UsesLeft: 1,
	}, hash[:], 2); !errors.Is(err, ErrLimit) {
		t.Fatalf("capped token #3 err = %v, want ErrLimit", err)
	}
	// 跨团队网络不可用于本团队 token。
	if err := s.CreateTokenCapped(ctx, team2, Token{
		ID: "cap-tok-x", NetworkUID: net1.UID, ExpiresAt: now.Add(time.Hour), UsesLeft: 1,
	}, []byte("cap-tok-x"), 20); !errors.Is(err, ErrNotFound) {
		t.Fatalf("foreign network token err = %v, want ErrNotFound", err)
	}

	u2, err := s.CreateUser(ctx, User{Username: "cap-user-2"})
	if err != nil {
		t.Fatal(err)
	}
	u3, err := s.CreateUser(ctx, User{Username: "cap-user-3"})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.AddTeamMemberCapped(ctx, team1, u2, RoleViewer, 2); err != nil {
		t.Fatalf("capped member #1: %v", err)
	}
	if err := s.AddTeamMemberCapped(ctx, team1, u3, RoleViewer, 2); !errors.Is(err, ErrLimit) {
		t.Fatalf("capped member #2 err = %v, want ErrLimit", err)
	}
	// 私有建号：用户 + 成员关系原子创建（private 不启用上限）。
	u4, err := s.CreateUserWithTeamMember(ctx, User{Username: "cap-user-4", Email: "Cap4@Example.com"}, team2, RoleOperator)
	if err != nil {
		t.Fatalf("CreateUserWithTeamMember: %v", err)
	}
	if m, err := s.GetTeamMember(ctx, team2, u4); err != nil || m.Role != RoleOperator {
		t.Fatalf("private user member = %+v, %v", m, err)
	}
	if u, _ := s.GetUserByID(ctx, u4); u.Email != "cap4@example.com" {
		t.Fatalf("email normalization = %q", u.Email)
	}

	// 离职回收：撤销该用户创建的 enroll token（仅本团队）。
	if n, err := s.DeleteTokensCreatedBy(ctx, team1, ownerID); err != nil || n != 2 {
		t.Fatalf("DeleteTokensCreatedBy = %d, %v, want 2", n, err)
	}
	if toks, _ := s.ListTokens(ctx); len(toks) != 0 {
		t.Fatalf("tokens after revoke = %+v", toks)
	}
	if n, err := s.DeleteTeamInvitesCreatedBy(ctx, team1, ownerID); err != nil || n != 0 {
		t.Fatalf("DeleteTeamInvitesCreatedBy = %d, %v", n, err)
	}
	// 邀请：创建/计数；存在未使用邀请时团队不可删除。
	invTeam, err := s.CreateTeamWithOwner(ctx, Team{Slug: "invite-team", Kind: TeamOrg}, ownerID)
	if err != nil {
		t.Fatalf("CreateTeamWithOwner(invite-team): %v", err)
	}
	invHash := sha256.Sum256([]byte("invite-1"))
	invID, err := s.CreateTeamInvite(ctx, TeamInvite{
		TeamID: invTeam, Role: RoleViewer, UsesLeft: 1,
		ExpiresAt: now.Add(time.Hour), CreatedAt: now, CreatedBy: ownerID,
	}, invHash[:])
	if err != nil || invID == 0 {
		t.Fatalf("CreateTeamInvite = %d, %v", invID, err)
	}
	if _, err := s.CreateTeamInvite(ctx, TeamInvite{
		TeamID: invTeam, Role: RoleViewer, UsesLeft: 1, ExpiresAt: now.Add(time.Hour),
	}, invHash[:]); !errors.Is(err, ErrExists) {
		t.Fatalf("CreateTeamInvite(dup hash) err = %v, want ErrExists", err)
	}
	if n, err := s.CountTeamInvites(ctx, invTeam); err != nil || n != 1 {
		t.Fatalf("CountTeamInvites = %d, %v, want 1", n, err)
	}
	if err := s.DeleteTeam(ctx, invTeam); !errors.Is(err, ErrNotEmpty) {
		t.Fatalf("DeleteTeam(pending invite) err = %v, want ErrNotEmpty", err)
	}
	if n, err := s.DeleteTeamInvitesCreatedBy(ctx, invTeam, ownerID); err != nil || n != 1 {
		t.Fatalf("DeleteTeamInvitesCreatedBy(invite-team) = %d, %v, want 1", n, err)
	}
	if err := s.DeleteTeam(ctx, invTeam); err != nil {
		t.Fatalf("DeleteTeam(after invite revoke): %v", err)
	}
	if err := s.AppendAudit(ctx, AuditEvent{
		Actor: "cli", Action: "test", Roles: []string{"system"},
		Detail: map[string]any{"ok": true},
	}); err != nil {
		t.Fatalf("AppendAudit: %v", err)
	}

	// 原子建队：用户 + 个人团队 + owner。
	u5, team5, err := s.CreateUserWithTeamOwner(ctx, User{Username: "cap-user-5"}, Team{
		Slug: "cap-team-5", Name: "Personal", Kind: TeamPersonal,
	})
	if err != nil {
		t.Fatalf("CreateUserWithTeamOwner: %v", err)
	}
	if m, err := s.GetTeamMember(ctx, team5, u5); err != nil || m.Role != RoleOwner {
		t.Fatalf("atomic owner = %+v, %v", m, err)
	}
	if team, _ := s.GetTeam(ctx, team5); team.CreatedBy != u5 {
		t.Fatalf("team created_by = %d, want %d", team.CreatedBy, u5)
	}
}

// TestTokenConsumeAtomic 并发扣减不允许超发（uses 上限是硬约束）。
func TestTokenConsumeAtomic(t *testing.T) {
	s := NewMem()
	ctx := context.Background()
	if err := s.CreateNetwork(ctx, Network{ID: "net-a", TeamID: 1}); err != nil {
		t.Fatal(err)
	}
	net, err := s.GetNetworkByTeamAndID(ctx, 1, "net-a")
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256([]byte("ol-enr-concurrent"))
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

// TestMemDisableTransferRace 验证"禁用"与"移交 owner"在 Mem 实现下互斥：
// 两者不可能同时成功，且最终不会出现"被禁用的 owner"。
func TestMemDisableTransferRace(t *testing.T) {
	ctx := context.Background()
	for i := 0; i < 32; i++ {
		s := NewMem()
		ownerID, err := s.CreateUser(ctx, User{Username: fmt.Sprintf("race-owner-%d", i)})
		if err != nil {
			t.Fatal(err)
		}
		targetID, err := s.CreateUser(ctx, User{Username: fmt.Sprintf("race-target-%d", i)})
		if err != nil {
			t.Fatal(err)
		}
		teamID, err := s.CreateTeamWithOwner(ctx, Team{Slug: fmt.Sprintf("race-team-%d", i), Kind: TeamOrg}, ownerID)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.AddTeamMember(ctx, teamID, targetID, RoleAdmin); err != nil {
			t.Fatal(err)
		}

		start := make(chan struct{})
		var disableErr, transferErr error
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			disableErr = s.DisableUserIfNotOwner(ctx, targetID)
		}()
		go func() {
			defer wg.Done()
			<-start
			transferErr = s.TransferTeamOwner(ctx, teamID, targetID)
		}()
		close(start)
		wg.Wait()

		if (disableErr == nil) == (transferErr == nil) {
			t.Fatalf("iteration %d: disable=%v transfer=%v, want exactly one success", i, disableErr, transferErr)
		}
		u, _ := s.GetUserByID(ctx, targetID)
		m, _ := s.GetTeamMember(ctx, teamID, targetID)
		if u.Disabled && m.Role == RoleOwner {
			t.Fatalf("iteration %d: disabled owner invariant violated (user=%+v member=%+v)", i, u, m)
		}
		if disableErr == nil && u.Disabled != true {
			t.Fatalf("iteration %d: disable succeeded but user is not disabled", i)
		}
		if transferErr == nil && m.Role != RoleOwner {
			t.Fatalf("iteration %d: transfer succeeded but role = %s", i, m.Role)
		}
	}
}
