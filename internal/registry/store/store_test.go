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

	"github.com/lanmusec/teleporter/internal/acl"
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
	if _, err := s.GetTokenByHash(ctx, hashC[:]); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetTokenByHash(unknown) err = %v, want ErrNotFound", err)
	}

	// 吊销后与未知同响应
	if err := s.DeleteToken(ctx, "tok-1"); err != nil {
		t.Fatalf("DeleteToken: %v", err)
	}
	if _, err := s.ConsumeToken(ctx, hashA[:], "peer4", now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("ConsumeToken(revoked) err = %v, want ErrNotFound", err)
	}
	if _, err := s.GetTokenByHash(ctx, hashA[:]); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetTokenByHash(revoked) err = %v, want ErrNotFound", err)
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

	// —— 团队删除：有网络或非 owner 成员时拒绝；清理后方可级联删除 ——
	if err := s.DeleteTeam(ctx, teamAID); !errors.Is(err, ErrNotEmpty) {
		t.Fatalf("DeleteTeam(with networks) err = %v, want ErrNotEmpty", err)
	}
	if err := s.DeleteNetwork(ctx, netA.UID); err != nil {
		t.Fatalf("DeleteNetwork(net-a): %v", err)
	}
	if toks, _ := s.ListTokens(ctx); len(toks) != 0 {
		t.Fatalf("tokens after net-a delete = %+v", toks)
	}
	if err := s.DeleteTeam(ctx, teamAID); !errors.Is(err, ErrNotEmpty) {
		t.Fatalf("DeleteTeam(with other members) err = %v, want ErrNotEmpty", err)
	}
	// owner 可能是 bob 或 carol（并发移交）；移除其余非 owner 成员后方可删除。
	members, err = s.ListTeamMembers(ctx, teamAID)
	if err != nil {
		t.Fatalf("ListTeamMembers: %v", err)
	}
	for _, m := range members {
		if m.Role == RoleOwner {
			continue
		}
		if err := s.RemoveTeamMember(ctx, teamAID, m.UserID); err != nil {
			t.Fatalf("RemoveTeamMember(%d): %v", m.UserID, err)
		}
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

// testT2Behavior 覆盖 T2 数据层：邀请（创建/列表/接受/上限/幂等/过期/次数）、
// API Token（创建/列表/哈希解析/删除/上限）、审计查询、恢复码单次消费与清理。
func testT2Behavior(t *testing.T, s Store) {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Millisecond)

	newUser := func(name string) uint64 {
		t.Helper()
		id, err := s.CreateUser(ctx, User{Username: name, Email: name + "@example.com"})
		if err != nil {
			t.Fatalf("CreateUser(%s): %v", name, err)
		}
		return id
	}

	ownerID := newUser("t2-owner")
	aliceID := newUser("t2-alice")
	bobID := newUser("t2-bob")
	carolID := newUser("t2-carol")
	teamID, err := s.CreateTeamWithOwner(ctx, Team{Slug: "t2-team", Name: "T2", Kind: TeamOrg}, ownerID)
	if err != nil {
		t.Fatalf("CreateTeamWithOwner: %v", err)
	}
	team2ID, err := s.CreateTeamWithOwner(ctx, Team{Slug: "t2-team-2", Name: "T2-2", Kind: TeamOrg}, ownerID)
	if err != nil {
		t.Fatalf("CreateTeamWithOwner(2): %v", err)
	}

	// —— 邀请创建 / 列表 / 上限 / 吊销 ——
	inv1Hash := sha256.Sum256([]byte("t2-invite-1"))
	inv1ID, err := s.CreateTeamInviteCapped(ctx, TeamInvite{
		TeamID: teamID, Role: RoleOperator, UsesLeft: 2,
		ExpiresAt: now.Add(time.Hour), CreatedAt: now, CreatedBy: ownerID,
	}, inv1Hash[:], 2)
	if err != nil || inv1ID == 0 {
		t.Fatalf("CreateTeamInviteCapped = %d, %v", inv1ID, err)
	}
	if _, err := s.CreateTeamInviteCapped(ctx, TeamInvite{
		TeamID: teamID, Role: RoleViewer, UsesLeft: 1, ExpiresAt: now.Add(time.Hour),
	}, inv1Hash[:], 2); !errors.Is(err, ErrExists) {
		t.Fatalf("invite dup hash err = %v, want ErrExists", err)
	}
	if _, err := s.CreateTeamInviteCapped(ctx, TeamInvite{
		TeamID: teamID, Role: RoleOwner, UsesLeft: 1, ExpiresAt: now.Add(time.Hour),
	}, []byte("t2-invite-owner"), 2); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("invite owner role err = %v, want ErrInvalidArgument", err)
	}
	inv2Hash := sha256.Sum256([]byte("t2-invite-2"))
	if _, err := s.CreateTeamInviteCapped(ctx, TeamInvite{
		TeamID: teamID, Role: RoleViewer, UsesLeft: 1, ExpiresAt: now.Add(time.Hour),
	}, inv2Hash[:], 2); err != nil {
		t.Fatalf("second invite: %v", err)
	}
	if _, err := s.CreateTeamInviteCapped(ctx, TeamInvite{
		TeamID: teamID, Role: RoleViewer, UsesLeft: 1, ExpiresAt: now.Add(time.Hour),
	}, []byte("t2-invite-3"), 2); !errors.Is(err, ErrLimit) {
		t.Fatalf("third pending invite err = %v, want ErrLimit", err)
	}
	if _, err := s.CreateTeamInviteCapped(ctx, TeamInvite{
		TeamID: 9999, Role: RoleViewer, UsesLeft: 1, ExpiresAt: now.Add(time.Hour),
	}, []byte("t2-invite-ghost"), 2); !errors.Is(err, ErrNotFound) {
		t.Fatalf("invite ghost team err = %v, want ErrNotFound", err)
	}
	invs, err := s.ListTeamInvites(ctx, teamID)
	if err != nil || len(invs) != 2 {
		t.Fatalf("ListTeamInvites = %+v, %v", invs, err)
	}
	if invs[0].ID != inv1ID || invs[0].Role != RoleOperator || invs[0].UsesLeft != 2 ||
		!invs[0].ExpiresAt.Equal(now.Add(time.Hour)) || invs[0].CreatedBy != ownerID {
		t.Fatalf("invite fields = %+v", invs[0])
	}
	if _, err := s.ListTeamInvites(ctx, 9999); !errors.Is(err, ErrNotFound) {
		t.Fatalf("ListTeamInvites(absent) err = %v, want ErrNotFound", err)
	}
	// 团队作用域：用其他团队 ID 吊销应 NotFound 且不生效。
	if err := s.DeleteTeamInvite(ctx, team2ID, inv2ID(invs)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("DeleteTeamInvite(wrong team) err = %v, want ErrNotFound", err)
	}
	if err := s.DeleteTeamInvite(ctx, teamID, inv2ID(invs)); err != nil {
		t.Fatalf("DeleteTeamInvite: %v", err)
	}
	if err := s.DeleteTeamInvite(ctx, teamID, inv2ID(invs)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("DeleteTeamInvite(again) err = %v, want ErrNotFound", err)
	}
	if invs, _ := s.ListTeamInvites(ctx, teamID); len(invs) != 1 {
		t.Fatalf("invites after delete = %+v", invs)
	}

	// —— 接受邀请：次数扣减 + 幂等（不重复扣减）——
	inv, already, err := s.AcceptTeamInvite(ctx, inv1Hash[:], aliceID, now, 20, 3, true)
	if err != nil || already || inv.TeamID != teamID || inv.Role != RoleOperator || inv.UsesLeft != 1 {
		t.Fatalf("AcceptTeamInvite(alice) = %+v, %v, %v", inv, already, err)
	}
	if m, err := s.GetTeamMember(ctx, teamID, aliceID); err != nil || m.Role != RoleOperator {
		t.Fatalf("alice member = %+v, %v", m, err)
	}
	if inv, already, err := s.AcceptTeamInvite(ctx, inv1Hash[:], aliceID, now, 20, 3, true); err != nil || !already || inv.UsesLeft != 1 {
		t.Fatalf("AcceptTeamInvite idempotent = %+v, %v, %v (uses must not decrement)", inv, already, err)
	}
	if inv, already, err := s.AcceptTeamInvite(ctx, inv1Hash[:], bobID, now, 20, 3, true); err != nil || already || inv.UsesLeft != 0 {
		t.Fatalf("AcceptTeamInvite(bob) = %+v, %v, %v", inv, already, err)
	}
	if _, _, err := s.AcceptTeamInvite(ctx, inv1Hash[:], carolID, now, 20, 3, true); !errors.Is(err, ErrTokenExhausted) {
		t.Fatalf("exhausted invite err = %v, want ErrTokenExhausted", err)
	}
	// 已用尽的邀请对已是成员者仍幂等成功。
	if _, already, err := s.AcceptTeamInvite(ctx, inv1Hash[:], bobID, now, 20, 3, true); err != nil || !already {
		t.Fatalf("exhausted invite for member = %v, %v", already, err)
	}
	if _, _, err := s.AcceptTeamInvite(ctx, []byte("t2-unknown"), carolID, now, 20, 3, true); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown invite err = %v, want ErrNotFound", err)
	}
	// 过期邀请
	expiredHash := sha256.Sum256([]byte("t2-invite-expired"))
	if _, err := s.CreateTeamInviteCapped(ctx, TeamInvite{
		TeamID: teamID, Role: RoleViewer, UsesLeft: 1, ExpiresAt: now.Add(-time.Minute),
	}, expiredHash[:], 0); err != nil {
		t.Fatalf("create expired invite: %v", err)
	}
	if _, _, err := s.AcceptTeamInvite(ctx, expiredHash[:], carolID, now, 20, 3, true); !errors.Is(err, ErrTokenExpired) {
		t.Fatalf("expired invite err = %v, want ErrTokenExpired", err)
	}
	// 禁用用户
	disID := newUser("t2-disabled")
	if err := s.SetUserDisabled(ctx, disID, true); err != nil {
		t.Fatal(err)
	}
	disHash := sha256.Sum256([]byte("t2-invite-disabled"))
	if _, err := s.CreateTeamInviteCapped(ctx, TeamInvite{
		TeamID: teamID, Role: RoleViewer, UsesLeft: 1, ExpiresAt: now.Add(time.Hour),
	}, disHash[:], 0); err != nil {
		t.Fatalf("create disabled invite: %v", err)
	}
	if _, _, err := s.AcceptTeamInvite(ctx, disHash[:], disID, now, 20, 3, true); !errors.Is(err, ErrUserDisabled) {
		t.Fatalf("disabled user invite err = %v, want ErrUserDisabled", err)
	}

	// —— 接受邀请：团队数 / 成员数上限（capped）——
	team3ID, err := s.CreateTeamWithOwner(ctx, Team{Slug: "t2-team-3", Name: "T2-3", Kind: TeamOrg}, ownerID)
	if err != nil {
		t.Fatal(err)
	}
	capHash := sha256.Sum256([]byte("t2-invite-cap"))
	if _, err := s.CreateTeamInviteCapped(ctx, TeamInvite{
		TeamID: team2ID, Role: RoleViewer, UsesLeft: 1, ExpiresAt: now.Add(time.Hour),
	}, capHash[:], 20); err != nil {
		t.Fatal(err)
	}
	// bob 当前仅在 teamID（1 个团队）；上限 2 可加入 team2。
	if _, _, err := s.AcceptTeamInvite(ctx, capHash[:], bobID, now, 20, 2, true); err != nil {
		t.Fatalf("accept under team cap: %v", err)
	}
	cap3Hash := sha256.Sum256([]byte("t2-invite-cap-3"))
	if _, err := s.CreateTeamInviteCapped(ctx, TeamInvite{
		TeamID: team3ID, Role: RoleViewer, UsesLeft: 1, ExpiresAt: now.Add(time.Hour),
	}, cap3Hash[:], 20); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.AcceptTeamInvite(ctx, cap3Hash[:], bobID, now, 20, 2, true); !errors.Is(err, ErrLimit) {
		t.Fatalf("team-count cap err = %v, want ErrLimit", err)
	}
	// private（capped=false）忽略上限。
	if _, _, err := s.AcceptTeamInvite(ctx, cap3Hash[:], bobID, now, 0, 0, false); err != nil {
		t.Fatalf("uncapped accept: %v", err)
	}
	// 成员数上限：team4 已有 owner，maxMembers=2 允许 1 人加入，下一人 ErrLimit。
	team4ID, err := s.CreateTeamWithOwner(ctx, Team{Slug: "t2-team-4", Name: "T2-4", Kind: TeamOrg}, ownerID)
	if err != nil {
		t.Fatal(err)
	}
	mHashA := sha256.Sum256([]byte("t2-invite-member-a"))
	mHashB := sha256.Sum256([]byte("t2-invite-member-b"))
	for _, h := range [][32]byte{mHashA, mHashB} {
		if _, err := s.CreateTeamInviteCapped(ctx, TeamInvite{
			TeamID: team4ID, Role: RoleViewer, UsesLeft: 1, ExpiresAt: now.Add(time.Hour),
		}, h[:], 20); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := s.AcceptTeamInvite(ctx, mHashA[:], carolID, now, 2, 0, true); err != nil {
		t.Fatalf("accept under member cap: %v", err)
	}
	if _, _, err := s.AcceptTeamInvite(ctx, mHashB[:], aliceID, now, 2, 0, true); !errors.Is(err, ErrLimit) {
		t.Fatalf("member cap err = %v, want ErrLimit", err)
	}

	// —— API Token ——
	tokExp := now.Add(24 * time.Hour)
	tokHash1 := sha256.Sum256([]byte("ol-api-1"))
	tok1ID, err := s.CreateAPITokenCapped(ctx, APIToken{
		UserID: aliceID, TeamID: teamID, Name: "ci", ExpiresAt: &tokExp, CreatedAt: now,
	}, tokHash1[:], 2)
	if err != nil || tok1ID == 0 {
		t.Fatalf("CreateAPITokenCapped = %d, %v", tok1ID, err)
	}
	tokHash2 := sha256.Sum256([]byte("ol-api-2"))
	if _, err := s.CreateAPITokenCapped(ctx, APIToken{
		UserID: aliceID, TeamID: teamID, Name: "cd", CreatedAt: now,
	}, tokHash2[:], 2); err != nil {
		t.Fatalf("api token #2: %v", err)
	}
	if _, err := s.CreateAPITokenCapped(ctx, APIToken{
		UserID: aliceID, TeamID: teamID, Name: "third", CreatedAt: now,
	}, []byte("ol-api-3"), 2); !errors.Is(err, ErrLimit) {
		t.Fatalf("api token cap err = %v, want ErrLimit", err)
	}
	if _, err := s.CreateAPITokenCapped(ctx, APIToken{
		UserID: aliceID, TeamID: teamID, Name: "dup", CreatedAt: now,
	}, tokHash1[:], 0); !errors.Is(err, ErrExists) {
		t.Fatalf("api token dup hash err = %v, want ErrExists", err)
	}
	// 上限按 (user, team) 计：同用户另一团队不受影响。
	if _, err := s.CreateAPITokenCapped(ctx, APIToken{
		UserID: aliceID, TeamID: team2ID, Name: "team2", CreatedAt: now,
	}, []byte("ol-api-team2"), 2); err != nil {
		t.Fatalf("api token other team: %v", err)
	}
	if _, err := s.CreateAPITokenCapped(ctx, APIToken{
		UserID: 9999, TeamID: teamID, Name: "ghost",
	}, []byte("ol-api-ghost"), 2); !errors.Is(err, ErrNotFound) {
		t.Fatalf("api token ghost user err = %v, want ErrNotFound", err)
	}
	toks, err := s.ListAPITokens(ctx, aliceID, teamID)
	if err != nil || len(toks) != 2 {
		t.Fatalf("ListAPITokens = %+v, %v", toks, err)
	}
	if toks[0].ID != tok1ID || toks[0].Name != "ci" || toks[0].ExpiresAt == nil || !toks[0].ExpiresAt.Equal(tokExp) {
		t.Fatalf("api token fields = %+v", toks[0])
	}
	if toks[1].ExpiresAt != nil {
		t.Fatalf("second token expiry = %v, want nil", toks[1].ExpiresAt)
	}
	gotTok, err := s.GetAPITokenByHash(ctx, tokHash1[:])
	if err != nil || gotTok.ID != tok1ID || gotTok.UserID != aliceID || gotTok.TeamID != teamID || gotTok.Name != "ci" {
		t.Fatalf("GetAPITokenByHash = %+v, %v", gotTok, err)
	}
	if _, err := s.GetAPITokenByHash(ctx, []byte("ol-api-unknown")); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetAPITokenByHash(unknown) err = %v, want ErrNotFound", err)
	}
	touchAt := now.Add(time.Minute)
	if err := s.TouchAPIToken(ctx, tok1ID, touchAt); err != nil {
		t.Fatalf("TouchAPIToken: %v", err)
	}
	if gotTok, _ := s.GetAPITokenByHash(ctx, tokHash1[:]); gotTok.LastUsedAt == nil || !gotTok.LastUsedAt.Equal(touchAt) {
		t.Fatalf("api token last_used = %+v", gotTok.LastUsedAt)
	}
	if err := s.TouchAPIToken(ctx, 9999, touchAt); !errors.Is(err, ErrNotFound) {
		t.Fatalf("TouchAPIToken(absent) err = %v, want ErrNotFound", err)
	}
	if err := s.DeleteAPIToken(ctx, aliceID, team2ID, tok1ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("DeleteAPIToken(wrong team) err = %v, want ErrNotFound", err)
	}
	if err := s.DeleteAPIToken(ctx, aliceID, teamID, tok1ID); err != nil {
		t.Fatalf("DeleteAPIToken: %v", err)
	}
	if _, err := s.GetAPITokenByHash(ctx, tokHash1[:]); !errors.Is(err, ErrNotFound) {
		t.Fatalf("api token after delete err = %v, want ErrNotFound", err)
	}
	if n, err := s.DeleteAPITokensForUserTeam(ctx, aliceID, teamID); err != nil || n != 1 {
		t.Fatalf("DeleteAPITokensForUserTeam = %d, %v, want 1", n, err)
	}
	if n, err := s.DeleteAPITokensForUser(ctx, aliceID); err != nil || n != 1 {
		t.Fatalf("DeleteAPITokensForUser = %d, %v, want 1", n, err)
	}
	if toks, _ := s.ListAPITokens(ctx, aliceID, team2ID); len(toks) != 0 {
		t.Fatalf("api tokens after delete all = %+v", toks)
	}

	// —— TOTP 恢复码：全量替换 + 单次消费 ——
	code1 := sha256.Sum256([]byte("recovery-1"))
	code2 := sha256.Sum256([]byte("recovery-2"))
	if err := s.SetUserRecoveryCodes(ctx, carolID, [][]byte{code1[:], code2[:]}); err != nil {
		t.Fatalf("SetUserRecoveryCodes: %v", err)
	}
	if err := s.ConsumeRecoveryCode(ctx, carolID, code1[:], now); err != nil {
		t.Fatalf("ConsumeRecoveryCode: %v", err)
	}
	if err := s.ConsumeRecoveryCode(ctx, carolID, code1[:], now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("ConsumeRecoveryCode(reuse) err = %v, want ErrNotFound", err)
	}
	if err := s.ConsumeRecoveryCode(ctx, carolID, []byte("recovery-unknown"), now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("ConsumeRecoveryCode(unknown) err = %v, want ErrNotFound", err)
	}
	// 全量替换：旧码失效，新码可用。
	if err := s.SetUserRecoveryCodes(ctx, carolID, [][]byte{code2[:]}); err != nil {
		t.Fatalf("SetUserRecoveryCodes(replace): %v", err)
	}
	if err := s.ConsumeRecoveryCode(ctx, carolID, code1[:], now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("replaced code err = %v, want ErrNotFound", err)
	}
	if err := s.ConsumeRecoveryCode(ctx, carolID, code2[:], now); err != nil {
		t.Fatalf("new code after replace: %v", err)
	}
	if err := s.SetUserRecoveryCodes(ctx, 9999, [][]byte{code1[:]}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("SetUserRecoveryCodes(absent user) err = %v, want ErrNotFound", err)
	}
	if err := s.DeleteUserRecoveryCodes(ctx, carolID); err != nil {
		t.Fatalf("DeleteUserRecoveryCodes: %v", err)
	}
	if err := s.ConsumeRecoveryCode(ctx, carolID, code2[:], now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("code after delete err = %v, want ErrNotFound", err)
	}

	// —— 审计：团队作用域、降序、limit/beforeID、排除账户级 ——
	for i := 0; i < 3; i++ {
		if err := s.AppendAudit(ctx, AuditEvent{
			TeamID: teamID, Actor: "t2", Action: "team-action",
		}); err != nil {
			t.Fatalf("AppendAudit(team): %v", err)
		}
	}
	if err := s.AppendAudit(ctx, AuditEvent{TeamID: team2ID, Actor: "t2", Action: "other-team"}); err != nil {
		t.Fatal(err)
	}
	if err := s.AppendAudit(ctx, AuditEvent{Actor: "t2", Action: "account-level"}); err != nil {
		t.Fatal(err)
	}
	evs, err := s.ListTeamAudit(ctx, teamID, 0, 0)
	if err != nil || len(evs) != 3 {
		t.Fatalf("ListTeamAudit = %+v, %v", evs, err)
	}
	if evs[0].ID == 0 || evs[0].ID <= evs[1].ID || evs[1].ID <= evs[2].ID {
		t.Fatalf("audit order/ids = %+v", evs)
	}
	for _, ev := range evs {
		if ev.TeamID != teamID || ev.Action != "team-action" || ev.At.IsZero() {
			t.Fatalf("audit row = %+v", ev)
		}
	}
	limited, err := s.ListTeamAudit(ctx, teamID, 2, 0)
	if err != nil || len(limited) != 2 || limited[0].ID != evs[0].ID || limited[1].ID != evs[1].ID {
		t.Fatalf("ListTeamAudit(limit=2) = %+v, %v", limited, err)
	}
	older, err := s.ListTeamAudit(ctx, teamID, 10, evs[1].ID)
	if err != nil || len(older) != 1 || older[0].ID != evs[2].ID {
		t.Fatalf("ListTeamAudit(beforeID) = %+v, %v", older, err)
	}
	if other, _ := s.ListTeamAudit(ctx, team2ID, 10, 0); len(other) != 1 || other[0].Action != "other-team" {
		t.Fatalf("team audit scoping = %+v", other)
	}

	// —— 未验证账号清理 ——
	old := now.Add(-10 * 24 * time.Hour)
	unverifiedID, personalTeamID, err := s.CreateUserWithTeamOwner(ctx, User{
		Username: "t2-stale", Email: "t2-stale@example.com", CreatedAt: old,
	}, Team{Slug: "t2-stale-personal", Kind: TeamPersonal, CreatedAt: old})
	if err != nil {
		t.Fatalf("create stale user: %v", err)
	}
	// 审计保留：团队删除后仍可查询（无 team FK）。
	if err := s.AppendAudit(ctx, AuditEvent{TeamID: personalTeamID, Actor: "t2", Action: "stale-team-audit"}); err != nil {
		t.Fatal(err)
	}
	verifiedID, err := s.CreateUser(ctx, User{Username: "t2-verified", EmailVerified: true, CreatedAt: old})
	if err != nil {
		t.Fatal(err)
	}
	recentID, err := s.CreateUser(ctx, User{Username: "t2-recent", CreatedAt: now})
	if err != nil {
		t.Fatal(err)
	}
	// 老而未验证、但仍是组织团队 owner：跳过（避免产生无 owner 团队）。
	orgOwnerID := newUser("t2-stale-org-owner")
	if err := s.SetUserEmailVerified(ctx, orgOwnerID, false); err != nil {
		t.Fatal(err)
	}
	if sn, ok := s.(*Mem); ok {
		sn.mu.Lock()
		u := sn.users[orgOwnerID]
		u.CreatedAt = old
		sn.users[orgOwnerID] = u
		sn.mu.Unlock()
	} else if pg, ok := s.(*Postgres); ok {
		if _, err := pg.db.ExecContext(ctx,
			`UPDATE overlink_users SET created_at = $2, email_verified = FALSE WHERE id = $1`,
			orgOwnerID, old); err != nil {
			t.Fatalf("backdate org owner: %v", err)
		}
	}
	orgTeamID, err := s.CreateTeamWithOwner(ctx, Team{Slug: "t2-org-owned", Kind: TeamOrg}, orgOwnerID)
	if err != nil {
		t.Fatal(err)
	}

	n, err := s.DeleteUnverifiedUsersBefore(ctx, now.Add(-7*24*time.Hour))
	if err != nil || n != 1 {
		t.Fatalf("DeleteUnverifiedUsersBefore = %d, %v, want 1", n, err)
	}
	if _, err := s.GetUserByID(ctx, unverifiedID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("stale user still present: %v", err)
	}
	if _, err := s.GetTeam(ctx, personalTeamID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("stale personal team still present: %v", err)
	}
	if _, err := s.GetUserByID(ctx, verifiedID); err != nil {
		t.Fatalf("verified user removed: %v", err)
	}
	if _, err := s.GetUserByID(ctx, recentID); err != nil {
		t.Fatalf("recent user removed: %v", err)
	}
	if _, err := s.GetUserByID(ctx, orgOwnerID); err != nil {
		t.Fatalf("org owner must be skipped, got %v", err)
	}
	if _, err := s.GetTeam(ctx, orgTeamID); err != nil {
		t.Fatalf("org team removed: %v", err)
	}
	if evs, err := s.ListTeamAudit(ctx, personalTeamID, 10, 0); err != nil || len(evs) != 1 || evs[0].Action != "stale-team-audit" {
		t.Fatalf("audit must survive team deletion: %+v, %v", evs, err)
	}
}

// inv2ID 返回列表中第二个邀请的 ID（测试辅助）。
func inv2ID(invs []TeamInvite) uint64 {
	if len(invs) < 2 {
		return 0
	}
	return invs[1].ID
}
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

// testIdentityBehavior 覆盖 OIDC 身份绑定的唯一性/原子建号（mem + PG 共用）。
func testIdentityBehavior(t *testing.T, s Store) {
	t.Helper()
	ctx := context.Background()
	const issuer = "https://idp.example.com"

	daveID, err := s.CreateUser(ctx, User{Username: "dave-oidc", Email: "Dave-OIDC@Example.com"})
	if err != nil {
		t.Fatalf("create dave: %v", err)
	}
	erinID, err := s.CreateUser(ctx, User{Username: "erin-oidc", Email: "erin-oidc@example.com"})
	if err != nil {
		t.Fatalf("create erin: %v", err)
	}

	if err := s.CreateUserIdentity(ctx, UserIdentity{
		Issuer: issuer, Subject: "sub-1", UserID: daveID, Email: "Dave-OIDC@Example.com",
	}); err != nil {
		t.Fatalf("CreateUserIdentity: %v", err)
	}
	got, err := s.GetUserIdentity(ctx, issuer, "sub-1")
	if err != nil || got.UserID != daveID || got.Email != "dave-oidc@example.com" || got.CreatedAt.IsZero() {
		t.Fatalf("GetUserIdentity = %+v, %v", got, err)
	}
	if got, err := s.GetUserIdentityByUser(ctx, daveID, issuer); err != nil || got.Subject != "sub-1" {
		t.Fatalf("GetUserIdentityByUser = %+v, %v", got, err)
	}
	if _, err := s.GetUserIdentity(ctx, issuer, "absent"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetUserIdentity(absent) err = %v, want ErrNotFound", err)
	}
	if _, err := s.GetUserIdentityByUser(ctx, daveID, "https://other.example.com"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetUserIdentityByUser(other issuer) err = %v, want ErrNotFound", err)
	}
	// 同一 (issuer,subject) 被其他用户占用。
	if err := s.CreateUserIdentity(ctx, UserIdentity{Issuer: issuer, Subject: "sub-1", UserID: erinID}); !errors.Is(err, ErrExists) {
		t.Fatalf("CreateUserIdentity(dup subject) err = %v, want ErrExists", err)
	}
	// 同一用户在同一 issuer 下只能绑定一个 subject。
	if err := s.CreateUserIdentity(ctx, UserIdentity{Issuer: issuer, Subject: "sub-1b", UserID: daveID}); !errors.Is(err, ErrExists) {
		t.Fatalf("CreateUserIdentity(dup user+issuer) err = %v, want ErrExists", err)
	}
	if err := s.CreateUserIdentity(ctx, UserIdentity{Issuer: "", Subject: "s", UserID: daveID}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("CreateUserIdentity(empty issuer) err = %v, want ErrInvalidArgument", err)
	}
	if err := s.CreateUserIdentity(ctx, UserIdentity{Issuer: issuer, Subject: "sub-ghost", UserID: 999999}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("CreateUserIdentity(absent user) err = %v, want ErrNotFound", err)
	}

	usersBefore, err := s.ListUsers(ctx)
	if err != nil {
		t.Fatal(err)
	}
	teamsBefore, err := s.ListTeams(ctx)
	if err != nil {
		t.Fatal(err)
	}

	// 原子建号（saas 个人团队 owner）+ 身份绑定。
	ownerID, teamID, err := s.CreateOIDCUserWithTeamOwner(ctx,
		User{Username: "oidc-owner", Email: "oidc-owner@example.com", EmailVerified: true},
		Team{Slug: "oidc-owner-team", Name: "oidc-owner", Kind: TeamPersonal},
		UserIdentity{Issuer: issuer, Subject: "sub-owner", Email: "oidc-owner@example.com"})
	if err != nil {
		t.Fatalf("CreateOIDCUserWithTeamOwner: %v", err)
	}
	if m, err := s.GetTeamMember(ctx, teamID, ownerID); err != nil || m.Role != RoleOwner {
		t.Fatalf("atomic owner member = %+v, %v", m, err)
	}
	if ident, err := s.GetUserIdentity(ctx, issuer, "sub-owner"); err != nil || ident.UserID != ownerID {
		t.Fatalf("atomic owner identity = %+v, %v", ident, err)
	}

	// 身份冲突时原子建号必须整体回滚（不留孤儿用户/团队）。
	if _, _, err := s.CreateOIDCUserWithTeamOwner(ctx,
		User{Username: "oidc-orphan", Email: "oidc-orphan@example.com"},
		Team{Slug: "oidc-orphan-team", Name: "oidc-orphan", Kind: TeamPersonal},
		UserIdentity{Issuer: issuer, Subject: "sub-1", Email: "oidc-orphan@example.com"}); !errors.Is(err, ErrExists) {
		t.Fatalf("atomic owner duplicate identity err = %v, want ErrExists", err)
	}
	if _, err := s.GetUserByUsernameOrEmail(ctx, "oidc-orphan"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("orphan user leaked: err = %v", err)
	}
	if users, _ := s.ListUsers(ctx); len(users) != len(usersBefore)+1 {
		t.Fatalf("users after failed atomic create = %d, want %d", len(users), len(usersBefore)+1)
	}
	if teams, _ := s.ListTeams(ctx); len(teams) != len(teamsBefore)+1 {
		t.Fatalf("teams after failed atomic create = %d, want %d", len(teams), len(teamsBefore)+1)
	}

	// 原子建号（private 加入既有团队，default_role）。
	memberID, err := s.CreateOIDCUserWithTeamMember(ctx,
		User{Username: "oidc-member", Email: "oidc-member@example.com", EmailVerified: true},
		teamID, RoleViewer,
		UserIdentity{Issuer: issuer, Subject: "sub-member", Email: "oidc-member@example.com"})
	if err != nil {
		t.Fatalf("CreateOIDCUserWithTeamMember: %v", err)
	}
	if m, err := s.GetTeamMember(ctx, teamID, memberID); err != nil || m.Role != RoleViewer {
		t.Fatalf("atomic member = %+v, %v", m, err)
	}
	if _, err := s.CreateOIDCUserWithTeamMember(ctx,
		User{Username: "oidc-orphan-member", Email: "oidc-orphan-member@example.com"},
		teamID, RoleViewer,
		UserIdentity{Issuer: issuer, Subject: "sub-1"}); !errors.Is(err, ErrExists) {
		t.Fatalf("atomic member duplicate identity err = %v, want ErrExists", err)
	}
	if _, err := s.GetUserByUsernameOrEmail(ctx, "oidc-orphan-member"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("orphan member leaked: err = %v", err)
	}
	if _, err := s.CreateOIDCUserWithTeamMember(ctx,
		User{Username: "oidc-bad-role", Email: "oidc-bad-role@example.com"},
		teamID, RoleOwner,
		UserIdentity{Issuer: issuer, Subject: "sub-role"}); !errors.Is(err, ErrOwnerImmutable) {
		t.Fatalf("atomic member owner role err = %v, want ErrOwnerImmutable", err)
	}

	if err := s.DeleteUserIdentity(ctx, issuer, "sub-member"); err != nil {
		t.Fatalf("DeleteUserIdentity: %v", err)
	}
	if _, err := s.GetUserIdentity(ctx, issuer, "sub-member"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetUserIdentity(deleted) err = %v, want ErrNotFound", err)
	}
	if err := s.DeleteUserIdentity(ctx, issuer, "sub-member"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("DeleteUserIdentity(again) err = %v, want ErrNotFound", err)
	}
	_ = erinID
}

// testPlatformBehavior 覆盖 T4-A1 store 语义：平台管理员（最后管理员保护）、
// 团队停用字段、按团队撤销 API Token/邀请、审计 scope 过滤与中继配置不覆盖。
func testPlatformBehavior(t *testing.T, s Store) {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Millisecond)

	mkUser := func(name string) uint64 {
		t.Helper()
		id, err := s.CreateUser(ctx, User{Username: name, Email: name + "@example.com"})
		if err != nil {
			t.Fatalf("CreateUser(%s): %v", name, err)
		}
		return id
	}
	admin1 := mkUser("plat-admin-1")
	admin2 := mkUser("plat-admin-2")
	disabled := mkUser("plat-disabled")
	if err := s.SetUserDisabled(ctx, disabled, true); err != nil {
		t.Fatal(err)
	}

	// —— 平台管理员 ——
	if err := s.AddPlatformAdmin(ctx, disabled, 0); !errors.Is(err, ErrUserDisabled) {
		t.Fatalf("AddPlatformAdmin(disabled) err = %v, want ErrUserDisabled", err)
	}
	if err := s.AddPlatformAdmin(ctx, 999999, 0); !errors.Is(err, ErrNotFound) {
		t.Fatalf("AddPlatformAdmin(absent) err = %v, want ErrNotFound", err)
	}
	if err := s.AddPlatformAdmin(ctx, admin1, 0); err != nil {
		t.Fatalf("AddPlatformAdmin(admin1): %v", err)
	}
	if err := s.AddPlatformAdmin(ctx, admin1, 0); !errors.Is(err, ErrExists) {
		t.Fatalf("AddPlatformAdmin(dup) err = %v, want ErrExists", err)
	}
	if ok, err := s.IsPlatformAdmin(ctx, admin1); err != nil || !ok {
		t.Fatalf("IsPlatformAdmin(admin1) = %v, %v", ok, err)
	}
	if ok, err := s.IsPlatformAdmin(ctx, admin2); err != nil || ok {
		t.Fatalf("IsPlatformAdmin(admin2) = %v, %v, want false", ok, err)
	}
	admins, err := s.ListPlatformAdmins(ctx)
	if err != nil || len(admins) != 1 || admins[0].UserID != admin1 || admins[0].CreatedAt.IsZero() {
		t.Fatalf("ListPlatformAdmins = %+v, %v", admins, err)
	}
	if err := s.RemovePlatformAdmin(ctx, admin1); !errors.Is(err, ErrLastPlatformAdmin) {
		t.Fatalf("RemovePlatformAdmin(last) err = %v, want ErrLastPlatformAdmin", err)
	}
	if err := s.AddPlatformAdmin(ctx, admin2, admin1); err != nil {
		t.Fatalf("AddPlatformAdmin(admin2): %v", err)
	}
	admins, _ = s.ListPlatformAdmins(ctx)
	if len(admins) != 2 || admins[0].UserID != admin1 || admins[1].UserID != admin2 || admins[1].GrantedBy != admin1 {
		t.Fatalf("admins after second grant = %+v", admins)
	}
	if err := s.RemovePlatformAdmin(ctx, admin1); err != nil {
		t.Fatalf("RemovePlatformAdmin(admin1): %v", err)
	}
	if err := s.RemovePlatformAdmin(ctx, admin2); !errors.Is(err, ErrLastPlatformAdmin) {
		t.Fatalf("RemovePlatformAdmin(admin2 last) err = %v, want ErrLastPlatformAdmin", err)
	}
	if err := s.RemovePlatformAdmin(ctx, 999999); !errors.Is(err, ErrNotFound) {
		t.Fatalf("RemovePlatformAdmin(absent) err = %v, want ErrNotFound", err)
	}

	// —— 团队停用 ——
	team1, err := s.CreateTeamWithOwner(ctx, Team{Slug: "plat-team-1", Name: "Plat 1", Kind: TeamOrg}, admin1)
	if err != nil {
		t.Fatal(err)
	}
	team2, err := s.CreateTeamWithOwner(ctx, Team{Slug: "plat-team-2", Name: "Plat 2", Kind: TeamOrg}, admin1)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetTeamSuspended(ctx, team1, true, "abuse", admin2, now); err != nil {
		t.Fatalf("SetTeamSuspended: %v", err)
	}
	got, err := s.GetTeam(ctx, team1)
	if err != nil || !got.Suspended() || got.SuspendedAt == nil || !got.SuspendedAt.Equal(now) ||
		got.SuspendedReason != "abuse" || got.SuspendedBy != admin2 {
		t.Fatalf("suspended team = %+v, %v", got, err)
	}
	if err := s.SetTeamSuspended(ctx, team1, false, "", 0, time.Time{}); err != nil {
		t.Fatalf("resume team: %v", err)
	}
	got, _ = s.GetTeam(ctx, team1)
	if got.Suspended() || got.SuspendedAt != nil || got.SuspendedReason != "" || got.SuspendedBy != 0 {
		t.Fatalf("resumed team = %+v", got)
	}
	if err := s.SetTeamSuspended(ctx, 999999, true, "", 0, now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("SetTeamSuspended(absent) err = %v, want ErrNotFound", err)
	}

	// —— 团队停用：撤销全部 enroll token（不误删他团队）——
	if err := s.CreateNetwork(ctx, Network{ID: "tok-net-1", TeamID: team1}); err != nil {
		t.Fatalf("CreateNetwork(team1): %v", err)
	}
	if err := s.CreateNetwork(ctx, Network{ID: "tok-net-2", TeamID: team2}); err != nil {
		t.Fatalf("CreateNetwork(team2): %v", err)
	}
	tokNet1, _ := s.GetNetworkByTeamAndID(ctx, team1, "tok-net-1")
	tokNet2, _ := s.GetNetworkByTeamAndID(ctx, team2, "tok-net-2")
	hashT1 := sha256.Sum256([]byte("plat-enroll-t1"))
	hashT2 := sha256.Sum256([]byte("plat-enroll-t2"))
	if err := s.CreateToken(ctx, Token{ID: "plat-enroll-t1", NetworkUID: tokNet1.UID, ExpiresAt: now.Add(time.Hour), UsesLeft: 1, CreatedAt: now}, hashT1[:]); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateToken(ctx, Token{ID: "plat-enroll-t2", NetworkUID: tokNet2.UID, ExpiresAt: now.Add(time.Hour), UsesLeft: 1, CreatedAt: now}, hashT2[:]); err != nil {
		t.Fatal(err)
	}
	if n, err := s.DeleteTokensForTeam(ctx, team1); err != nil || n != 1 {
		t.Fatalf("DeleteTokensForTeam = %d, %v, want 1", n, err)
	}
	if _, err := s.GetTokenByHash(ctx, hashT1[:]); !errors.Is(err, ErrNotFound) {
		t.Fatalf("team1 token after DeleteTokensForTeam err = %v, want ErrNotFound", err)
	}
	if _, err := s.GetTokenByHash(ctx, hashT2[:]); err != nil {
		t.Fatalf("team2 token must survive: %v", err)
	}

	// —— 团队作用域撤销 API Token / 邀请 ——
	sumA := sha256.Sum256([]byte("plat-api-a"))
	sumB := sha256.Sum256([]byte("plat-api-b"))
	if _, err := s.CreateAPITokenCapped(ctx, APIToken{UserID: admin1, TeamID: team1, Name: "a"}, sumA[:], 0); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateAPITokenCapped(ctx, APIToken{UserID: admin1, TeamID: team2, Name: "b"}, sumB[:], 0); err != nil {
		t.Fatal(err)
	}
	if n, err := s.DeleteAPITokensForTeam(ctx, team1); err != nil || n != 1 {
		t.Fatalf("DeleteAPITokensForTeam = %d, %v", n, err)
	}
	if toks, _ := s.ListAPITokens(ctx, admin1, team2); len(toks) != 1 {
		t.Fatalf("team2 api tokens = %+v", toks)
	}
	invA := sha256.Sum256([]byte("plat-inv-a"))
	invB := sha256.Sum256([]byte("plat-inv-b"))
	for _, spec := range []struct {
		team uint64
		hash [32]byte
	}{{team1, invA}, {team2, invB}} {
		if _, err := s.CreateTeamInvite(ctx, TeamInvite{
			TeamID: spec.team, Role: RoleViewer, UsesLeft: 1,
			ExpiresAt: now.Add(time.Hour), CreatedAt: now, CreatedBy: admin1,
		}, spec.hash[:]); err != nil {
			t.Fatalf("create invite team %d: %v", spec.team, err)
		}
	}
	if n, err := s.DeleteTeamInvites(ctx, team1); err != nil || n != 1 {
		t.Fatalf("DeleteTeamInvites = %d, %v", n, err)
	}
	if invs, _ := s.ListTeamInvites(ctx, team2); len(invs) != 1 {
		t.Fatalf("team2 invites = %+v", invs)
	}

	// —— 审计 scope 与过滤 ——
	appendEv := func(ev AuditEvent) uint64 {
		t.Helper()
		if err := s.AppendAudit(ctx, ev); err != nil {
			t.Fatalf("AppendAudit: %v", err)
		}
		// ID 单调递增；查询一次以取得分配后的 ID。
		evs, err := s.ListAudit(ctx, AuditFilter{Action: ev.Action, Limit: 1})
		if err != nil || len(evs) != 1 {
			t.Fatalf("ListAudit(%s) = %+v, %v", ev.Action, evs, err)
		}
		if ev.Scope == "" {
			want := DeriveAuditScope(ev.TeamID)
			if evs[0].Scope != want {
				t.Fatalf("derived scope = %q, want %q", evs[0].Scope, want)
			}
		}
		return evs[0].ID
	}
	teamEvID := appendEv(AuditEvent{TeamID: team1, Actor: "plat-actor", Action: "plat.team.ev", Method: "PUT"})
	accountEvID := appendEv(AuditEvent{Actor: "plat-actor", Action: "plat.account.ev"})
	platformEvID := appendEv(AuditEvent{Scope: "platform", Actor: "plat-actor", Action: "plat.platform.ev"})
	if teamEvID == 0 || accountEvID == 0 || platformEvID == 0 {
		t.Fatal("audit ids not assigned")
	}
	teamOnly, err := s.ListAudit(ctx, AuditFilter{Scope: "team", Limit: 100})
	if err != nil || len(teamOnly) == 0 {
		t.Fatalf("ListAudit(scope=team) = %+v, %v", teamOnly, err)
	}
	for _, ev := range teamOnly {
		if ev.Scope != "team" || ev.TeamID == 0 {
			t.Fatalf("team scope leaked: %+v", ev)
		}
	}
	acc, err := s.ListAudit(ctx, AuditFilter{Scope: "account", Action: "plat.account.ev"})
	if err != nil || len(acc) != 1 || acc[0].ID != accountEvID {
		t.Fatalf("ListAudit(account) = %+v, %v", acc, err)
	}
	plat, err := s.ListAudit(ctx, AuditFilter{Scope: "platform", Actor: "plat-actor"})
	if err != nil || len(plat) != 1 || plat[0].ID != platformEvID || plat[0].Action != "plat.platform.ev" {
		t.Fatalf("ListAudit(platform) = %+v, %v", plat, err)
	}
	byTeam, err := s.ListAudit(ctx, AuditFilter{TeamID: team1, Action: "plat.team.ev"})
	if err != nil || len(byTeam) != 1 || byTeam[0].ID != teamEvID {
		t.Fatalf("ListAudit(team_id) = %+v, %v", byTeam, err)
	}
	older, err := s.ListAudit(ctx, AuditFilter{Actor: "plat-actor", BeforeID: platformEvID})
	if err != nil || len(older) != 2 || older[0].ID != accountEvID || older[1].ID != teamEvID {
		t.Fatalf("ListAudit(before) = %+v, %v", older, err)
	}
	// 平台/账户事件不得出现在团队审计。
	if evs, err := s.ListTeamAudit(ctx, team1, 100, 0); err != nil || len(evs) != 1 || evs[0].ID != teamEvID {
		t.Fatalf("ListTeamAudit = %+v, %v", evs, err)
	}

	// —— 中继配置：Ensure 不覆盖既有值 ——
	before, err := s.GetRelayConfig(ctx)
	if err != nil {
		t.Fatal(err)
	}
	created, err := s.EnsureRelayConfig(ctx, RelayConfig{Region: "ensure-should-not-win", MaxReservations: 1, CircuitDurationSec: 1, CircuitDataBytes: 1})
	if err != nil {
		t.Fatalf("EnsureRelayConfig: %v", err)
	}
	if created {
		t.Fatalf("EnsureRelayConfig returned created=true despite existing config")
	}
	after, _ := s.GetRelayConfig(ctx)
	if after != before {
		t.Fatalf("EnsureRelayConfig overwrote relay config: %+v -> %+v", before, after)
	}

	// —— 未验证清理不得隐式删除平台管理员 ——
	if u, err := s.GetUserByID(ctx, admin2); err != nil || u.EmailVerified {
		t.Fatalf("test precondition admin2: %+v, %v", u, err)
	}
	plain := mkUser("plat-cleanup-plain")
	if _, err := s.DeleteUnverifiedUsersBefore(ctx, now.Add(time.Hour)); err != nil {
		t.Fatalf("DeleteUnverifiedUsersBefore: %v", err)
	}
	if _, err := s.GetUserByID(ctx, admin2); err != nil {
		t.Fatalf("unverified platform admin deleted by cleanup: %v", err)
	}
	if _, err := s.GetUserByID(ctx, plain); !errors.Is(err, ErrNotFound) {
		t.Fatalf("plain unverified user not cleaned: %v", err)
	}
}

// testRevokeTeamNodes 验证显式硬处置只清理目标团队的节点/路由/known_peers/
// 令牌/节点配置，并递增 revision。
func testRevokeTeamNodes(t *testing.T, s Store) {
	t.Helper()
	ctx := context.Background()

	owner, err := s.CreateUser(ctx, User{Username: "revoke-owner"})
	if err != nil {
		t.Fatal(err)
	}
	teamID, err := s.CreateTeamWithOwner(ctx, Team{Slug: "revoke-team", Kind: TeamOrg}, owner)
	if err != nil {
		t.Fatal(err)
	}
	otherOwner, err := s.CreateUser(ctx, User{Username: "revoke-other-owner"})
	if err != nil {
		t.Fatal(err)
	}
	otherTeam, err := s.CreateTeamWithOwner(ctx, Team{Slug: "revoke-other-team", Kind: TeamOrg}, otherOwner)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.CreateNetwork(ctx, Network{ID: "revoke-net", TeamID: teamID}); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateNetwork(ctx, Network{ID: "revoke-net", TeamID: otherTeam}); err != nil {
		t.Fatal(err)
	}
	net, err := s.GetNetworkByTeamAndID(ctx, teamID, "revoke-net")
	if err != nil {
		t.Fatal(err)
	}
	otherNet, err := s.GetNetworkByTeamAndID(ctx, otherTeam, "revoke-net")
	if err != nil {
		t.Fatal(err)
	}

	nodes := []struct {
		peer string
		uid  uint64
		vn   string
	}{
		{"revoke-peer-1", net.UID, "10.240.11.0/24"},
		{"revoke-peer-2", net.UID, "10.240.12.0/24"},
		{"revoke-peer-other", otherNet.UID, "10.240.13.0/24"},
	}
	for _, n := range nodes {
		if _, err := s.PutNode(ctx, Node{
			PeerID: n.peer, NetworkUID: n.uid, LastSeen: time.Now(),
			Vnets: []Vnet{{RealSubnet: "192.168.50.0/24", Cidr: n.vn, GatewayVIP: "10.240.11.1"}},
		}); err != nil {
			t.Fatal(err)
		}
		if err := s.PutKnownPeer(ctx, KnownPeer{PeerID: n.peer, NetworkUID: n.uid}); err != nil {
			t.Fatal(err)
		}
	}
	sum := sha256.Sum256([]byte("revoke-store-token"))
	if err := s.CreateToken(ctx, Token{
		ID: "revoke-store-token", NetworkUID: net.UID,
		ExpiresAt: time.Now().Add(time.Hour), UsesLeft: 1, CreatedAt: time.Now(),
	}, sum[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PutNodeConfig(ctx, "revoke-peer-1", net.UID, NodeConfigOverride{}); err != nil {
		t.Fatal(err)
	}
	before, err := s.Revision(ctx)
	if err != nil {
		t.Fatal(err)
	}

	n, err := s.RevokeTeamNodes(ctx, teamID)
	if err != nil || n != 2 {
		t.Fatalf("RevokeTeamNodes = %d, %v; want 2, nil", n, err)
	}
	remaining, err := s.ListNodes(ctx)
	if err != nil || len(remaining) != 1 || remaining[0].PeerID != "revoke-peer-other" {
		t.Fatalf("nodes after revoke = %+v, %v", remaining, err)
	}
	routes, err := s.Routes(ctx)
	if err != nil || len(routes) != 1 || routes[0].NetworkUID != otherNet.UID {
		t.Fatalf("routes after revoke = %+v, %v", routes, err)
	}
	known, err := s.ListKnownPeers(ctx)
	if err != nil || len(known) != 1 || known[0].PeerID != "revoke-peer-other" {
		t.Fatalf("known peers after revoke = %+v, %v", known, err)
	}
	if _, err := s.GetTokenByHash(ctx, sum[:]); !errors.Is(err, ErrNotFound) {
		t.Fatalf("target enroll token after revoke = %v, want ErrNotFound", err)
	}
	if _, _, err := s.GetNodeConfig(ctx, "revoke-peer-1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetNodeConfig after revoke = %v, want ErrNotFound", err)
	}
	after, err := s.Revision(ctx)
	if err != nil || after <= before {
		t.Fatalf("revision after revoke = %d (before %d), %v", after, before, err)
	}
	if _, err := s.RevokeTeamNodes(ctx, 999999); !errors.Is(err, ErrNotFound) {
		t.Fatalf("RevokeTeamNodes(absent) = %v, want ErrNotFound", err)
	}
}

// testPlacementPeering 覆盖 T4-B1 数据层：placement 唯一/规范化/空网络更新、
// peering 状态机、同团队约束、legacy 拒绝、冲突防御与非传递直连视图。
func testPlacementPeering(t *testing.T, s Store) {
	t.Helper()
	ctx := context.Background()

	ua, err := s.CreateUser(ctx, User{Username: "pp-alice", Email: "pp-alice@example.com"})
	if err != nil {
		t.Fatalf("create user a: %v", err)
	}
	ub, err := s.CreateUser(ctx, User{Username: "pp-bob", Email: "pp-bob@example.com"})
	if err != nil {
		t.Fatalf("create user b: %v", err)
	}
	teamA, err := s.CreateTeamWithOwner(ctx, Team{Slug: "pp-team-a", Name: "PP A", Kind: TeamOrg}, ua)
	if err != nil {
		t.Fatalf("create team a: %v", err)
	}
	teamB, err := s.CreateTeamWithOwner(ctx, Team{Slug: "pp-team-b", Name: "PP B", Kind: TeamOrg}, ub)
	if err != nil {
		t.Fatalf("create team b: %v", err)
	}

	mkNet := func(teamID uint64, id, placement string) Network {
		t.Helper()
		if err := s.CreateNetwork(ctx, Network{ID: id, TeamID: teamID, VnetPlacement: placement}); err != nil {
			t.Fatalf("create network %s: %v", id, err)
		}
		n, err := s.GetNetworkByTeamAndID(ctx, teamID, id)
		if err != nil {
			t.Fatalf("load network %s: %v", id, err)
		}
		return n
	}
	a1 := mkNet(teamA, "pp-a1", "10.240.0.0/20")
	a2 := mkNet(teamA, "pp-a2", "10.240.16.0/20")
	a3 := mkNet(teamA, "pp-a3", "10.240.32.0/20")
	b1 := mkNet(teamB, "pp-b1", "10.240.48.0/20")
	legacy := mkNet(teamA, "pp-legacy", "")
	empty := mkNet(teamA, "pp-empty", "")

	// placement：全局唯一（完全重叠/包含均 ErrExists）。
	if err := s.CreateNetwork(ctx, Network{ID: "pp-dup", TeamID: teamA, VnetPlacement: "10.240.0.0/20"}); !errors.Is(err, ErrExists) {
		t.Fatalf("CreateNetwork(duplicate placement) = %v, want ErrExists", err)
	}
	if err := s.CreateNetwork(ctx, Network{ID: "pp-dup2", TeamID: teamA, VnetPlacement: "10.240.0.0/21"}); !errors.Is(err, ErrExists) {
		t.Fatalf("CreateNetwork(overlap placement) = %v, want ErrExists", err)
	}
	placements, err := s.ListVnetPlacements(ctx)
	if err != nil {
		t.Fatalf("ListVnetPlacements: %v", err)
	}
	if len(placements) != 4 {
		t.Fatalf("ListVnetPlacements = %+v, want 4", placements)
	}
	for _, p := range placements {
		if p.CIDR == "" || p.NetworkID == "" || p.NetworkID == "pp-legacy" || p.TeamID == 0 {
			t.Fatalf("placement view = %+v", p)
		}
	}

	// 仅空网络可更新 placement；冲突返回 ErrExists。
	if err := s.UpdateNetworkPlacement(ctx, empty.UID, "10.240.64.0/20"); err != nil {
		t.Fatalf("UpdateNetworkPlacement(empty): %v", err)
	}
	if err := s.UpdateNetworkPlacement(ctx, empty.UID, "10.240.0.0/20"); !errors.Is(err, ErrExists) {
		t.Fatalf("UpdateNetworkPlacement(overlap) = %v, want ErrExists", err)
	}
	if err := s.UpdateNetworkPlacement(ctx, empty.UID, "not-a-cidr"); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("UpdateNetworkPlacement(invalid) = %v, want ErrInvalidArgument", err)
	}
	if err := s.UpdateNetworkPlacement(ctx, 999999, "10.240.80.0/20"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("UpdateNetworkPlacement(absent) = %v, want ErrNotFound", err)
	}
	emptyTok := mkNet(teamA, "pp-empty-token", "")
	sumTok := sha256.Sum256([]byte("pp-empty-token-secret"))
	if err := s.CreateToken(ctx, Token{
		ID: "pp-empty-token", NetworkUID: emptyTok.UID,
		ExpiresAt: time.Now().Add(time.Hour), UsesLeft: 1, CreatedAt: time.Now(),
	}, sumTok[:]); err != nil {
		t.Fatalf("CreateToken: %v", err)
	}
	if err := s.UpdateNetworkPlacement(ctx, emptyTok.UID, "10.240.80.0/20"); !errors.Is(err, ErrNotEmpty) {
		t.Fatalf("UpdateNetworkPlacement(non-empty token) = %v, want ErrNotEmpty", err)
	}
	if _, err := s.PutNode(ctx, Node{PeerID: "pp-node-empty", NetworkUID: empty.UID, Vnets: []Vnet{{
		RealSubnet: "192.168.50.0/24", Cidr: "10.240.64.0/24", GatewayVIP: "10.240.64.1",
	}}}); err != nil {
		t.Fatalf("PutNode: %v", err)
	}
	if err := s.UpdateNetworkPlacement(ctx, empty.UID, "10.240.80.0/20"); !errors.Is(err, ErrNotEmpty) {
		t.Fatalf("UpdateNetworkPlacement(non-empty node) = %v, want ErrNotEmpty", err)
	}

	// BeginNetworkRegistration 原子锁定 placement；锁定后不可再改（幂等）。
	wireA := mkNet(teamA, "pp-wire-a", "10.240.96.0/20")
	if got, err := s.BeginNetworkRegistration(ctx, wireA.UID); err != nil || got != "10.240.96.0/20" {
		t.Fatalf("BeginNetworkRegistration = %q, %v", got, err)
	}
	if got, err := s.BeginNetworkRegistration(ctx, wireA.UID); err != nil || got != "10.240.96.0/20" {
		t.Fatalf("BeginNetworkRegistration (idempotent) = %q, %v", got, err)
	}
	if err := s.UpdateNetworkPlacement(ctx, wireA.UID, "10.240.112.0/20"); !errors.Is(err, ErrLocked) {
		t.Fatalf("UpdateNetworkPlacement(locked) = %v, want ErrLocked", err)
	}
	wireLegacy := mkNet(teamA, "pp-wire-legacy", "")
	if got, err := s.BeginNetworkRegistration(ctx, wireLegacy.UID); err != nil || got != "" {
		t.Fatalf("BeginNetworkRegistration(legacy) = %q, %v", got, err)
	}
	if err := s.UpdateNetworkPlacement(ctx, wireLegacy.UID, "10.240.224.0/20"); !errors.Is(err, ErrLocked) {
		t.Fatalf("UpdateNetworkPlacement(locked legacy) = %v, want ErrLocked", err)
	}
	if _, err := s.BeginNetworkRegistration(ctx, 999999); !errors.Is(err, ErrNotFound) {
		t.Fatalf("BeginNetworkRegistration(absent) = %v, want ErrNotFound", err)
	}

	// peering：同团队、双方 placed、CIDR 不相交。
	if _, err := s.CreatePeering(ctx, a1.UID, a1.UID, ua); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("CreatePeering(self) = %v, want ErrInvalidArgument", err)
	}
	if _, err := s.CreatePeering(ctx, a1.UID, 999999, ua); !errors.Is(err, ErrNotFound) {
		t.Fatalf("CreatePeering(absent target) = %v, want ErrNotFound", err)
	}
	legacyB := mkNet(teamB, "pp-legacy-b", "")
	if _, err := s.CreatePeering(ctx, a1.UID, legacyB.UID, ua); !errors.Is(err, ErrPlacementRequired) {
		t.Fatalf("CreatePeering(cross-team legacy) = %v, want ErrPlacementRequired", err)
	}
	if _, err := s.CreatePeering(ctx, a1.UID, legacy.UID, ua); !errors.Is(err, ErrPlacementRequired) {
		t.Fatalf("CreatePeering(legacy) = %v, want ErrPlacementRequired", err)
	}

	p12, err := s.CreatePeering(ctx, a1.UID, a2.UID, ua)
	if err != nil {
		t.Fatalf("CreatePeering: %v", err)
	}
	if p12.Status != PeeringPending || p12.NetworkAUID != a1.UID || p12.NetworkBUID != a2.UID || p12.RequestedBy != ua {
		t.Fatalf("peering = %+v", p12)
	}
	if _, err := s.CreatePeering(ctx, a2.UID, a1.UID, ua); !errors.Is(err, ErrExists) {
		t.Fatalf("CreatePeering(duplicate canonical) = %v, want ErrExists", err)
	}
	if got, err := s.ListPeeringsForNetwork(ctx, a1.UID); err != nil || len(got) != 1 || got[0].ID != p12.ID {
		t.Fatalf("ListPeeringsForNetwork = %+v, %v", got, err)
	}
	if got, err := s.ListPeeringsForTeam(ctx, teamA, PeeringPending); err != nil || len(got) != 1 {
		t.Fatalf("ListPeeringsForTeam(pending) = %+v, %v", got, err)
	}
	if got, err := s.ListPeeringsForTeam(ctx, teamB, ""); err != nil || len(got) != 0 {
		t.Fatalf("ListPeeringsForTeam(team b) = %+v, %v", got, err)
	}
	if _, err := s.AcceptPeering(ctx, teamB, p12.ID, ub); !errors.Is(err, ErrNotFound) {
		t.Fatalf("AcceptPeering(wrong team) = %v, want ErrNotFound", err)
	}
	active, err := s.AcceptPeering(ctx, teamA, p12.ID, ua)
	if err != nil || active.Status != PeeringActive || active.ApprovedBy != ua {
		t.Fatalf("AcceptPeering = %+v, %v", active, err)
	}
	if _, err := s.AcceptPeering(ctx, teamA, p12.ID, ua); !errors.Is(err, ErrPeeringNotPending) {
		t.Fatalf("AcceptPeering(active) = %v, want ErrPeeringNotPending", err)
	}
	if got, err := s.ActivePeerNetworkUIDs(ctx, a1.UID); err != nil || len(got) != 1 || got[0] != a2.UID {
		t.Fatalf("ActivePeerNetworkUIDs(a1) = %v, %v", got, err)
	}

	// 非传递：a2 同时 active a3，a1 只看到 a2。
	p23, err := s.CreatePeering(ctx, a2.UID, a3.UID, ua)
	if err != nil {
		t.Fatalf("CreatePeering(a2,a3): %v", err)
	}
	if _, err := s.AcceptPeering(ctx, teamA, p23.ID, ua); err != nil {
		t.Fatalf("AcceptPeering(a2,a3): %v", err)
	}
	if got, err := s.ActivePeerNetworkUIDs(ctx, a1.UID); err != nil || len(got) != 1 || got[0] != a2.UID {
		t.Fatalf("ActivePeerNetworkUIDs(a1) transitive = %v, %v", got, err)
	}

	// 撤销：立即从 active 视图移除；rejected/revoked 可重新发起。
	rev, err := s.RevokePeering(ctx, teamA, p12.ID)
	if err != nil || rev.Status != PeeringRevoked {
		t.Fatalf("RevokePeering = %+v, %v", rev, err)
	}
	if rev2, err := s.RevokePeering(ctx, teamA, p12.ID); err != nil || rev2.Status != PeeringRevoked {
		t.Fatalf("RevokePeering(idempotent) = %+v, %v", rev2, err)
	}
	if got, err := s.ActivePeerNetworkUIDs(ctx, a1.UID); err != nil || len(got) != 0 {
		t.Fatalf("ActivePeerNetworkUIDs after revoke = %v, %v", got, err)
	}
	if _, err := s.RevokePeering(ctx, teamB, p12.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("RevokePeering(wrong team) = %v, want ErrNotFound", err)
	}
	again, err := s.CreatePeering(ctx, a1.UID, a2.UID, ua)
	if err != nil || again.Status != PeeringPending || again.ID != p12.ID {
		t.Fatalf("CreatePeering(after revoke) = %+v, %v", again, err)
	}
	rej, err := s.RejectPeering(ctx, teamA, again.ID)
	if err != nil || rej.Status != PeeringRejected {
		t.Fatalf("RejectPeering = %+v, %v", rej, err)
	}
	if _, err := s.RejectPeering(ctx, teamA, again.ID); !errors.Is(err, ErrPeeringNotPending) {
		t.Fatalf("RejectPeering(rejected) = %v, want ErrPeeringNotPending", err)
	}
	if got, err := s.ListPeeringsForTeam(ctx, teamA, PeeringRejected); err != nil || len(got) != 1 || got[0].ID != again.ID {
		t.Fatalf("ListPeeringsForTeam(rejected) = %+v, %v", got, err)
	}

	// —— T4-B2 跨团队：发起方 teamA，目标团队 teamB（仅目标可审批）——
	// a1 与 b1 的旧同团队用例已结束；此处 a1 不再有 pending/active。
	xp, err := s.CreatePeering(ctx, a1.UID, b1.UID, ua)
	if err != nil {
		t.Fatalf("CreatePeering(cross-team): %v", err)
	}
	if xp.Status != PeeringPending || xp.RequestedNetworkUID != a1.UID {
		t.Fatalf("cross-team peering = %+v", xp)
	}
	if _, err := s.CreatePeering(ctx, b1.UID, a1.UID, ub); !errors.Is(err, ErrExists) {
		t.Fatalf("CreatePeering(cross-team duplicate canonical) = %v, want ErrExists", err)
	}
	if got, err := s.ListPeeringsForTeam(ctx, teamA, PeeringPending); err != nil || len(got) != 1 || got[0].RequestedNetworkUID != a1.UID {
		t.Fatalf("ListPeeringsForTeam(teamA cross pending) = %+v, %v", got, err)
	}
	if got, err := s.ListPeeringsForTeam(ctx, teamB, PeeringPending); err != nil || len(got) != 1 || got[0].ID != xp.ID {
		t.Fatalf("ListPeeringsForTeam(teamB cross pending) = %+v, %v", got, err)
	}
	// 发起方团队不能接受/拒绝（ErrNotFound，不泄露）；无关团队同理。
	if _, err := s.AcceptPeering(ctx, teamA, xp.ID, ua); !errors.Is(err, ErrNotFound) {
		t.Fatalf("AcceptPeering(requester team) = %v, want ErrNotFound", err)
	}
	if _, err := s.RejectPeering(ctx, teamA, xp.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("RejectPeering(requester team) = %v, want ErrNotFound", err)
	}
	activeCross, err := s.AcceptPeering(ctx, teamB, xp.ID, ub)
	if err != nil || activeCross.Status != PeeringActive || activeCross.ApprovedBy != ub {
		t.Fatalf("AcceptPeering(target team) = %+v, %v", activeCross, err)
	}
	if got, err := s.ActivePeerNetworkUIDs(ctx, a1.UID); err != nil || len(got) != 1 || got[0] != b1.UID {
		t.Fatalf("ActivePeerNetworkUIDs(cross) = %v, %v", got, err)
	}
	if got, err := s.ActivePeerNetworkUIDs(ctx, b1.UID); err != nil || len(got) != 1 || got[0] != a1.UID {
		t.Fatalf("ActivePeerNetworkUIDs(cross reverse) = %v, %v", got, err)
	}
	// 任一侧 owner 可撤销（此处发起方 teamA）。
	if rev, err := s.RevokePeering(ctx, teamA, xp.ID); err != nil || rev.Status != PeeringRevoked {
		t.Fatalf("RevokePeering(requester team cross) = %+v, %v", rev, err)
	}
	// 反方向重新发起：b1 -> a1，方向随 RequestedNetworkUID 翻转；目标 teamA 审批。
	xp2, err := s.CreatePeering(ctx, b1.UID, a1.UID, ub)
	if err != nil || xp2.Status != PeeringPending || xp2.RequestedNetworkUID != b1.UID {
		t.Fatalf("CreatePeering(cross reverse) = %+v, %v", xp2, err)
	}
	if _, err := s.AcceptPeering(ctx, teamB, xp2.ID, ub); !errors.Is(err, ErrNotFound) {
		t.Fatalf("AcceptPeering(reverse requester team) = %v, want ErrNotFound", err)
	}
	if _, err := s.AcceptPeering(ctx, teamA, xp2.ID, ua); err != nil {
		t.Fatalf("AcceptPeering(reverse target team): %v", err)
	}
	// 目标侧（teamA）也可撤销。
	if rev, err := s.RevokePeering(ctx, teamA, xp2.ID); err != nil || rev.Status != PeeringRevoked {
		t.Fatalf("RevokePeering(target team cross) = %+v, %v", rev, err)
	}
	// 拒绝：仅目标团队；发起方团队 404。
	xp3, err := s.CreatePeering(ctx, a1.UID, b1.UID, ua)
	if err != nil {
		t.Fatalf("CreatePeering(cross again): %v", err)
	}
	if _, err := s.RejectPeering(ctx, teamA, xp3.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("RejectPeering(requester team cross) = %v, want ErrNotFound", err)
	}
	if rej, err := s.RejectPeering(ctx, teamB, xp3.ID); err != nil || rej.Status != PeeringRejected {
		t.Fatalf("RejectPeering(target team cross) = %+v, %v", rej, err)
	}
	if got, err := s.ActivePeerNetworkUIDs(ctx, a1.UID); err != nil || len(got) != 0 {
		t.Fatalf("ActivePeerNetworkUIDs after cross reject = %v, %v", got, err)
	}
}
