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
)

func TestMemStore(t *testing.T) {
	s := NewMem()
	testStoreBehavior(t, s)
	testCappedLimits(t, s)
	testT2Behavior(t, s)
	testIdentityBehavior(t, s)
	testPlatformBehavior(t, s)
	testRevokeTeamNodes(t, s)
	testPlacementPeering(t, s)
}

// TestMemEnsureRelayConfigInsertOnly 首启种子只插入一次，后续值不被覆盖。
func TestMemEnsureRelayConfigInsertOnly(t *testing.T) {
	ctx := context.Background()
	s := NewMem()
	first := RelayConfig{Region: "seed-1", MaxReservations: 7, CircuitDurationSec: 30, CircuitDataBytes: 1 << 20}
	created, err := s.EnsureRelayConfig(ctx, first)
	if err != nil || !created {
		t.Fatalf("EnsureRelayConfig(first) = %v, %v", created, err)
	}
	second := RelayConfig{Region: "seed-2", MaxReservations: 9, CircuitDurationSec: 60, CircuitDataBytes: 2 << 20}
	created, err = s.EnsureRelayConfig(ctx, second)
	if err != nil || created {
		t.Fatalf("EnsureRelayConfig(second) = %v, %v, want false", created, err)
	}
	got, _ := s.GetRelayConfig(ctx)
	if got != first {
		t.Fatalf("relay config overwritten: %+v", got)
	}
	// 平台/API 修改后（source=platform），后续部署种子（重启）不得覆盖。
	platformCfg := RelayConfig{Region: "platform", MaxReservations: 11, CircuitDurationSec: 45, CircuitDataBytes: 3 << 20}
	if err := s.UpdateRelayConfig(ctx, platformCfg); err != nil {
		t.Fatalf("UpdateRelayConfig: %v", err)
	}
	created, err = s.EnsureRelayConfig(ctx, second)
	if err != nil || created {
		t.Fatalf("EnsureRelayConfig(after platform update) = %v, %v, want false", created, err)
	}
	if got, _ := s.GetRelayConfig(ctx); got != platformCfg {
		t.Fatalf("platform relay config overwritten by seed: %+v", got)
	}
}

// TestMemCapsConcurrent 验证上限检查与写入在同一锁内，不会并发超限。
func TestMemCapsConcurrent(t *testing.T) {
	s := NewMem()
	ctx := context.Background()
	ownerID, err := s.CreateUser(ctx, User{Username: "conc-owner"})
	if err != nil {
		t.Fatal(err)
	}
	teamID, err := s.CreateTeamWithOwner(ctx, Team{Slug: "conc-team", Name: "Conc"}, ownerID)
	if err != nil {
		t.Fatal(err)
	}
	const limit = 5
	var wg sync.WaitGroup
	var ok int64
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			err := s.CreateNetworkCapped(ctx, Network{ID: fmt.Sprintf("conc-net-%d", i), TeamID: teamID}, limit)
			if err == nil {
				atomic.AddInt64(&ok, 1)
			}
		}(i)
	}
	wg.Wait()
	if ok != limit {
		t.Fatalf("created = %d, want %d", ok, limit)
	}
	if nets, _ := s.ListNetworksByTeam(ctx, teamID); len(nets) != limit {
		t.Fatalf("networks = %d, want %d", len(nets), limit)
	}
}

// TestMemInviteAcceptAtomic 并发接受同一邀请：成功数恰好等于 uses_left。
func TestMemInviteAcceptAtomic(t *testing.T) {
	s := NewMem()
	ctx := context.Background()
	ownerID, err := s.CreateUser(ctx, User{Username: "inv-owner"})
	if err != nil {
		t.Fatal(err)
	}
	teamID, err := s.CreateTeamWithOwner(ctx, Team{Slug: "inv-team-conc", Kind: TeamOrg}, ownerID)
	if err != nil {
		t.Fatal(err)
	}
	const uses = 10
	hash := sha256.Sum256([]byte("invite-concurrent"))
	if _, err := s.CreateTeamInvite(ctx, TeamInvite{
		TeamID: teamID, Role: RoleViewer, UsesLeft: uses,
		ExpiresAt: time.Now().Add(time.Hour),
	}, hash[:]); err != nil {
		t.Fatal(err)
	}
	const workers = 40
	ids := make([]uint64, workers)
	for i := range ids {
		id, err := s.CreateUser(ctx, User{Username: fmt.Sprintf("inv-user-%d", i)})
		if err != nil {
			t.Fatal(err)
		}
		ids[i] = id
	}
	var wg sync.WaitGroup
	var ok int64
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(uid uint64) {
			defer wg.Done()
			if _, _, err := s.AcceptTeamInvite(ctx, hash[:], uid, time.Now(), 0, 0, false); err == nil {
				atomic.AddInt64(&ok, 1)
			}
		}(ids[i])
	}
	wg.Wait()
	if ok != uses {
		t.Fatalf("accepted = %d, want %d", ok, uses)
	}
	if members, _ := s.ListTeamMembers(ctx, teamID); len(members) != uses+1 {
		t.Fatalf("members = %d, want %d", len(members), uses+1)
	}
}

// TestMemInviteAcceptCapAtomic 并发接受时成员上限不超限（事务 + 锁语义）。
func TestMemInviteAcceptCapAtomic(t *testing.T) {
	s := NewMem()
	ctx := context.Background()
	ownerID, err := s.CreateUser(ctx, User{Username: "inv-cap-owner"})
	if err != nil {
		t.Fatal(err)
	}
	teamID, err := s.CreateTeamWithOwner(ctx, Team{Slug: "inv-cap-team", Kind: TeamOrg}, ownerID)
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256([]byte("invite-cap-concurrent"))
	if _, err := s.CreateTeamInvite(ctx, TeamInvite{
		TeamID: teamID, Role: RoleViewer, UsesLeft: 100,
		ExpiresAt: time.Now().Add(time.Hour),
	}, hash[:]); err != nil {
		t.Fatal(err)
	}
	const workers, maxMembers = 20, 5
	ids := make([]uint64, workers)
	for i := range ids {
		id, err := s.CreateUser(ctx, User{Username: fmt.Sprintf("inv-cap-user-%d", i)})
		if err != nil {
			t.Fatal(err)
		}
		ids[i] = id
	}
	var wg sync.WaitGroup
	var ok int64
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(uid uint64) {
			defer wg.Done()
			if _, _, err := s.AcceptTeamInvite(ctx, hash[:], uid, time.Now(), maxMembers, 0, true); err == nil {
				atomic.AddInt64(&ok, 1)
			}
		}(ids[i])
	}
	wg.Wait()
	if ok != maxMembers-1 {
		t.Fatalf("accepted = %d, want %d", ok, maxMembers-1)
	}
	if members, _ := s.ListTeamMembers(ctx, teamID); len(members) != maxMembers {
		t.Fatalf("members = %d, want %d", len(members), maxMembers)
	}
}

// TestMemDeleteTeamMemberRace 并发添加成员 vs 删除团队：同一把大锁下二者
// 不可能同时成功，且删除成功后不允许再写入成员。
func TestMemDeleteTeamMemberRace(t *testing.T) {
	ctx := context.Background()
	for i := 0; i < 32; i++ {
		s := NewMem()
		ownerID, err := s.CreateUser(ctx, User{Username: fmt.Sprintf("del-race-owner-%d", i)})
		if err != nil {
			t.Fatal(err)
		}
		targetID, err := s.CreateUser(ctx, User{Username: fmt.Sprintf("del-race-member-%d", i)})
		if err != nil {
			t.Fatal(err)
		}
		teamID, err := s.CreateTeamWithOwner(ctx, Team{
			Slug: fmt.Sprintf("del-race-team-%d", i), Kind: TeamOrg,
		}, ownerID)
		if err != nil {
			t.Fatal(err)
		}

		start := make(chan struct{})
		var addErr, delErr error
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			addErr = s.AddTeamMember(ctx, teamID, targetID, RoleViewer)
		}()
		go func() {
			defer wg.Done()
			<-start
			delErr = s.DeleteTeam(ctx, teamID)
		}()
		close(start)
		wg.Wait()

		if addErr == nil && delErr == nil {
			t.Fatalf("iteration %d: add and delete both succeeded", i)
		}
		if delErr == nil {
			if !errors.Is(addErr, ErrNotFound) {
				t.Fatalf("iteration %d: delete won but add err = %v, want ErrNotFound", i, addErr)
			}
			if _, err := s.GetTeam(ctx, teamID); !errors.Is(err, ErrNotFound) {
				t.Fatalf("iteration %d: team still present after delete: %v", i, err)
			}
			continue
		}
		if !errors.Is(delErr, ErrNotEmpty) {
			t.Fatalf("iteration %d: delete err = %v, want ErrNotEmpty", i, delErr)
		}
		if _, err := s.GetTeamMember(ctx, teamID, targetID); err != nil {
			t.Fatalf("iteration %d: member missing after refused delete: %v", i, err)
		}
	}
}

// TestMemAPITokenCapAtomic 并发创建 API Token：成功数恰好等于上限。
func TestMemAPITokenCapAtomic(t *testing.T) {
	s := NewMem()
	ctx := context.Background()
	userID, err := s.CreateUser(ctx, User{Username: "tok-cap-user"})
	if err != nil {
		t.Fatal(err)
	}
	teamID, err := s.CreateTeamWithOwner(ctx, Team{Slug: "tok-cap-team", Kind: TeamOrg}, userID)
	if err != nil {
		t.Fatal(err)
	}
	const limit = 5
	var wg sync.WaitGroup
	var ok int64
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			h := sha256.Sum256([]byte(fmt.Sprintf("ol-api-conc-%d", i)))
			_, err := s.CreateAPITokenCapped(ctx, APIToken{
				UserID: userID, TeamID: teamID, Name: fmt.Sprintf("t%d", i),
			}, h[:], limit)
			if err == nil {
				atomic.AddInt64(&ok, 1)
			}
		}(i)
	}
	wg.Wait()
	if ok != limit {
		t.Fatalf("created = %d, want %d", ok, limit)
	}
	if toks, _ := s.ListAPITokens(ctx, userID, teamID); len(toks) != limit {
		t.Fatalf("api tokens = %d, want %d", len(toks), limit)
	}
}

// TestMemPlacementPeeringRace 验证并发建网/建 peering/接受时互斥不变量
// （-race 下运行），不产生重复 placement 或多个 active 记录。
func TestMemPlacementPeeringRace(t *testing.T) {
	ctx := context.Background()
	s := NewMem()
	uid, err := s.CreateUser(ctx, User{Username: "race-pp"})
	if err != nil {
		t.Fatal(err)
	}
	teamID, err := s.CreateTeamWithOwner(ctx, Team{Slug: "race-pp", Name: "Race", Kind: TeamOrg}, uid)
	if err != nil {
		t.Fatal(err)
	}

	const n = 16
	var wg sync.WaitGroup
	var okCount int32
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			err := s.CreateNetwork(ctx, Network{
				ID: fmt.Sprintf("race-net-%d", i), TeamID: teamID, VnetPlacement: "10.240.0.0/20",
			})
			switch {
			case err == nil:
				atomic.AddInt32(&okCount, 1)
			case errors.Is(err, ErrExists):
			default:
				t.Errorf("CreateNetwork: %v", err)
			}
		}(i)
	}
	wg.Wait()
	if okCount != 1 {
		t.Fatalf("concurrent placement create succeeded %d times, want 1", okCount)
	}

	if err := s.CreateNetwork(ctx, Network{ID: "race-a", TeamID: teamID, VnetPlacement: "10.240.16.0/20"}); err != nil {
		t.Fatal(err)
	}
	a, err := s.GetNetworkByTeamAndID(ctx, teamID, "race-a")
	if err != nil {
		t.Fatal(err)
	}
	// 并发的获胜者 ID 不确定：按 placement 找到该网络。
	placements, err := s.ListVnetPlacements(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var b Network
	found := false
	for _, p := range placements {
		if p.CIDR == "10.240.0.0/20" {
			b, err = s.GetNetworkByUID(ctx, p.NetworkUID)
			if err != nil {
				t.Fatal(err)
			}
			found = true
		}
	}
	if !found {
		t.Fatalf("placement 10.240.0.0/20 not found in %+v", placements)
	}

	var peerID uint64
	var peerErr error
	var peerOK int32
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			p, err := s.CreatePeering(ctx, a.UID, b.UID, uid)
			if err == nil {
				atomic.AddInt32(&peerOK, 1)
				peerID = p.ID
			} else if !errors.Is(err, ErrExists) {
				peerErr = err
			}
		}()
	}
	wg.Wait()
	if peerErr != nil || peerOK != 1 || peerID == 0 {
		t.Fatalf("concurrent CreatePeering: ok=%d id=%d err=%v", peerOK, peerID, peerErr)
	}

	var acceptOK int32
	var acceptErr error
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := s.AcceptPeering(ctx, teamID, peerID, uid); err == nil {
				atomic.AddInt32(&acceptOK, 1)
			} else if !errors.Is(err, ErrPeeringNotPending) {
				acceptErr = err
			}
		}()
	}
	wg.Wait()
	if acceptErr != nil || acceptOK != 1 {
		t.Fatalf("concurrent AcceptPeering: ok=%d err=%v", acceptOK, acceptErr)
	}
}

// TestMemPeeringVnetConflictDefense 直接篡改内存 placement（绕过唯一索引）验证
// peering 创建/接受仍有 CIDR 交集防御，不依赖索引。
func TestMemPeeringVnetConflictDefense(t *testing.T) {
	ctx := context.Background()
	s := NewMem()
	uid, err := s.CreateUser(ctx, User{Username: "overlap"})
	if err != nil {
		t.Fatal(err)
	}
	teamID, err := s.CreateTeamWithOwner(ctx, Team{Slug: "overlap", Name: "Overlap", Kind: TeamOrg}, uid)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []Network{
		{ID: "ov-a", TeamID: teamID, VnetPlacement: "10.240.0.0/20"},
		{ID: "ov-b", TeamID: teamID, VnetPlacement: "10.240.16.0/20"},
	} {
		if err := s.CreateNetwork(ctx, n); err != nil {
			t.Fatal(err)
		}
	}
	a, _ := s.GetNetworkByTeamAndID(ctx, teamID, "ov-a")
	b, _ := s.GetNetworkByTeamAndID(ctx, teamID, "ov-b")
	// 模拟历史/手工数据：b 的 placement 落入 a。
	s.mu.Lock()
	bb := s.networks[b.UID]
	bb.VnetPlacement = "10.240.8.0/20"
	s.networks[b.UID] = bb
	s.mu.Unlock()

	if _, err := s.CreatePeering(ctx, a.UID, b.UID, uid); !errors.Is(err, ErrVnetConflict) {
		t.Fatalf("CreatePeering(overlap) = %v, want ErrVnetConflict", err)
	}
}
