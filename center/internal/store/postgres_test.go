package store

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pressly/goose/v3"
)

func pgDSN(t *testing.T) string {
	t.Helper()
	dsn := os.Getenv("TELEPORTER_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("set TELEPORTER_TEST_PG_DSN to run postgres store tests")
	}
	return dsn
}

func TestPostgresStore(t *testing.T) {
	dsn := pgDSN(t)
	ctx := context.Background()

	p, err := NewPostgres(ctx, dsn)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer p.Close()

	if _, err := p.db.ExecContext(ctx,
		`TRUNCATE teleporter_nodes, teleporter_routes, teleporter_acl, teleporter_networks, teleporter_tokens,
			teleporter_known_peers, teleporter_node_config, teleporter_relay_config,
			teleporter_platform_admins,
			teleporter_users, teleporter_user_tokens, teleporter_user_recovery_codes, teleporter_user_identities,
			teleporter_teams, teleporter_team_members, teleporter_team_invites, teleporter_api_tokens, teleporter_audit, teleporter_audit_heads, teleporter_audit_outbox
			RESTART IDENTITY CASCADE;
		 UPDATE teleporter_meta SET revision = 0`); err != nil {
		t.Fatalf("reset: %v", err)
	}
	testStoreBehavior(t, p)
	testCappedLimits(t, p)
	testT2Behavior(t, p)
	testIdentityBehavior(t, p)
	testPlatformBehavior(t, p)
	testRevokeTeamNodes(t, p)
	testPlacementPeering(t, p)
}

// TestPostgresTokenConsumeAtomic 并发扣减在 PG 侧同样不允许超发。
func TestPostgresTokenConsumeAtomic(t *testing.T) {
	dsn := pgDSN(t)
	ctx := context.Background()

	p, err := NewPostgres(ctx, dsn)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer p.Close()

	if _, err := p.db.ExecContext(ctx,
		`TRUNCATE teleporter_tokens, teleporter_networks, teleporter_teams, teleporter_users RESTART IDENTITY CASCADE`); err != nil {
		t.Fatalf("reset tokens: %v", err)
	}
	uid, err := p.CreateUser(ctx, User{Username: "atomic-owner"})
	if err != nil {
		t.Fatal(err)
	}
	tid, err := p.CreateTeamWithOwner(ctx, Team{Slug: "atomic-team", Kind: TeamOrg}, uid)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.CreateNetwork(ctx, Network{ID: "net-a", TeamID: tid}); err != nil {
		t.Fatal(err)
	}
	net, err := p.GetNetworkByTeamAndID(ctx, tid, "net-a")
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256([]byte("tp-enr-concurrent-pg"))
	if err := p.CreateToken(ctx, Token{ID: "tok-pg", NetworkUID: net.UID, ExpiresAt: time.Now().Add(time.Hour), UsesLeft: 10, CreatedAt: time.Now()}, hash[:]); err != nil {
		t.Fatal(err)
	}
	const workers = 40
	var wg sync.WaitGroup
	var ok int64
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if _, err := p.ConsumeToken(ctx, hash[:], fmt.Sprintf("peer-%d", i), time.Now()); err == nil {
				atomic.AddInt64(&ok, 1)
			}
		}(i)
	}
	wg.Wait()
	if ok != 10 {
		t.Fatalf("successful consumes = %d, want 10", ok)
	}
}

// TestPostgresPlacementRegistrationRace 验证 BeginNetworkRegistration 与
// UpdateNetworkPlacement 在 PG 上串行化：注册拿到的 placement 必须等于最终
// placement，绝不会"update 成功后仍按旧 placement 分配 vnet"。
func TestPostgresPlacementRegistrationRace(t *testing.T) {
	dsn := pgDSN(t)
	ctx := context.Background()

	p, err := NewPostgres(ctx, dsn)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer p.Close()

	if _, err := p.db.ExecContext(ctx,
		`TRUNCATE teleporter_nodes, teleporter_routes, teleporter_networks, teleporter_teams, teleporter_users RESTART IDENTITY CASCADE`); err != nil {
		t.Fatalf("reset: %v", err)
	}
	uid, err := p.CreateUser(ctx, User{Username: "race-owner"})
	if err != nil {
		t.Fatal(err)
	}
	tid, err := p.CreateTeamWithOwner(ctx, Team{Slug: "race-team", Kind: TeamOrg}, uid)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 10; i++ {
		oldPlace := fmt.Sprintf("10.%d.0.0/20", 128+i)
		newPlace := fmt.Sprintf("10.%d.0.0/20", 228+i)
		if err := p.CreateNetwork(ctx, Network{
			ID: fmt.Sprintf("race-%d", i), TeamID: tid, VnetPlacement: oldPlace,
		}); err != nil {
			t.Fatalf("create network %d: %v", i, err)
		}
		net, err := p.GetNetworkByTeamAndID(ctx, tid, fmt.Sprintf("race-%d", i))
		if err != nil {
			t.Fatal(err)
		}

		start := make(chan struct{})
		var (
			wg         sync.WaitGroup
			beginPlace string
			beginErr   error
			updErr     error
		)
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			beginPlace, beginErr = p.BeginNetworkRegistration(ctx, net.UID)
		}()
		go func() {
			defer wg.Done()
			<-start
			updErr = p.UpdateNetworkPlacement(ctx, net.UID, newPlace)
		}()
		close(start)
		wg.Wait()

		if beginErr != nil {
			t.Fatalf("iteration %d: BeginNetworkRegistration: %v", i, beginErr)
		}
		if updErr != nil && !errors.Is(updErr, ErrLocked) {
			t.Fatalf("iteration %d: UpdateNetworkPlacement = %v, want nil or ErrLocked", i, updErr)
		}
		got, err := p.GetNetworkByUID(ctx, net.UID)
		if err != nil {
			t.Fatal(err)
		}
		if beginPlace != got.VnetPlacement {
			t.Fatalf("iteration %d: registration observed %q but network placement is %q (update err=%v)",
				i, beginPlace, got.VnetPlacement, updErr)
		}
		if updErr == nil && beginPlace != newPlace {
			t.Fatalf("iteration %d: update won but registration observed %q, want %q", i, beginPlace, newPlace)
		}
		if errors.Is(updErr, ErrLocked) && beginPlace != oldPlace {
			t.Fatalf("iteration %d: lock won but registration observed %q, want %q", i, beginPlace, oldPlace)
		}
	}
}

func TestPostgresMigrationsIdempotent(t *testing.T) {
	dsn := pgDSN(t)
	ctx := context.Background()

	p1, err := NewPostgres(ctx, dsn)
	if err != nil {
		t.Fatalf("first open: %v", err)
	}
	p1.Close()

	p2, err := NewPostgres(ctx, dsn)
	if err != nil {
		t.Fatalf("second open (migrations must be idempotent): %v", err)
	}
	p2.Close()
}

// TestPostgresMigration0010LegacyOrphans 验证 0010 的 Down/Up 可重入：
// 先降到 0009，构造旧 DeleteNetwork 遗留的孤儿行，再升级应清理孤儿并成功建列/FK。
func TestPostgresMigration0010LegacyOrphans(t *testing.T) {
	dsn := pgDSN(t)
	ctx := context.Background()

	p, err := NewPostgres(ctx, dsn)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer p.Close()

	// 先清空网络（级联子表），避免既有数据在 Down 恢复旧主键时冲突。
	if _, err := p.db.ExecContext(ctx, `DELETE FROM teleporter_networks`); err != nil {
		t.Fatalf("clear networks: %v", err)
	}
	goose.SetBaseFS(migrationsFS)
	goose.SetLogger(goose.NopLogger())
	if err := goose.SetDialect("postgres"); err != nil {
		t.Fatal(err)
	}
	if err := goose.DownTo(p.db, "migrations", 9); err != nil {
		t.Fatalf("down to 0009 (0010 Down must be valid): %v", err)
	}

	seed := []string{
		`INSERT INTO teleporter_networks (id, name) VALUES ('live', 'live')`,
		`INSERT INTO teleporter_nodes (peer_id, last_seen, network_id) VALUES
			('peer-live', now(), 'live'), ('peer-orphan', now(), 'gone')`,
		`INSERT INTO teleporter_routes (vnet_cidr, real_subnet, peer_id, network_id) VALUES
			('10.1.0.0/24', '192.168.1.0/24', 'peer-live', 'live'),
			('10.2.0.0/24', '192.168.2.0/24', 'peer-orphan', 'gone')`,
		`INSERT INTO teleporter_acl (source_vnet, dest_vnet, network_id) VALUES
			('*', '*', 'live'), ('*', '*', 'gone')`,
		`INSERT INTO teleporter_tokens (id, token_hash, network_id, expires_at, uses_left) VALUES
			('tok-live', '\x01', 'live', now() + interval '1 hour', 1),
			('tok-orphan', '\x02', 'gone', now() + interval '1 hour', 1)`,
		`INSERT INTO teleporter_known_peers (peer_id, network_id) VALUES
			('peer-live', 'live'), ('peer-orphan', 'gone')`,
		`INSERT INTO teleporter_node_config (peer_id, network_id) VALUES
			('peer-live', 'live'), ('peer-orphan', 'gone')`,
	}
	for _, q := range seed {
		if _, err := p.db.ExecContext(ctx, q); err != nil {
			t.Fatalf("seed legacy rows (%s): %v", q, err)
		}
	}
	if err := goose.Up(p.db, "migrations"); err != nil {
		t.Fatalf("up to 0010 with legacy orphans (must clean up and succeed): %v", err)
	}

	checks := []struct {
		name string
		q    string
		want int
	}{
		{"nodes", `SELECT count(*) FROM teleporter_nodes`, 1},
		{"routes", `SELECT count(*) FROM teleporter_routes`, 1},
		{"acl", `SELECT count(*) FROM teleporter_acl`, 1},
		{"tokens", `SELECT count(*) FROM teleporter_tokens`, 1},
		{"known_peers", `SELECT count(*) FROM teleporter_known_peers`, 1},
		{"node_config", `SELECT count(*) FROM teleporter_node_config`, 1},
		{"networks", `SELECT count(*) FROM teleporter_networks WHERE id = 'live' AND team_id IS NOT NULL`, 1},
		{"default team", `SELECT count(*) FROM teleporter_teams WHERE slug = 'default'`, 1},
	}
	for _, c := range checks {
		var got int
		if err := p.db.QueryRowContext(ctx, c.q).Scan(&got); err != nil {
			t.Fatalf("check %s: %v", c.name, err)
		}
		if got != c.want {
			t.Fatalf("%s rows after 0010 upgrade = %d, want %d", c.name, got, c.want)
		}
	}
}

// TestPostgresDisableTransferRace 并发禁用 vs 移交：行锁串行化后恰好一个成功，
// 且不会留下"被禁用的 owner"。
func TestPostgresDisableTransferRace(t *testing.T) {
	dsn := pgDSN(t)
	ctx := context.Background()
	p, err := NewPostgres(ctx, dsn)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer p.Close()

	if _, err := p.db.ExecContext(ctx,
		`TRUNCATE teleporter_nodes, teleporter_routes, teleporter_acl, teleporter_networks, teleporter_tokens,
			teleporter_known_peers, teleporter_node_config, teleporter_relay_config,
			teleporter_users, teleporter_user_tokens, teleporter_user_recovery_codes,
			teleporter_teams, teleporter_team_members, teleporter_team_invites, teleporter_api_tokens, teleporter_audit, teleporter_audit_heads, teleporter_audit_outbox
			RESTART IDENTITY CASCADE`); err != nil {
		t.Fatalf("reset: %v", err)
	}
	ownerID, err := p.CreateUser(ctx, User{Username: "pg-race-owner"})
	if err != nil {
		t.Fatal(err)
	}
	targetID, err := p.CreateUser(ctx, User{Username: "pg-race-target"})
	if err != nil {
		t.Fatal(err)
	}
	teamID, err := p.CreateTeamWithOwner(ctx, Team{Slug: "pg-race-team", Kind: TeamOrg}, ownerID)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.AddTeamMember(ctx, teamID, targetID, RoleAdmin); err != nil {
		t.Fatal(err)
	}

	start := make(chan struct{})
	var disableErr, transferErr error
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		<-start
		disableErr = p.DisableUserIfNotOwner(ctx, targetID)
	}()
	go func() {
		defer wg.Done()
		<-start
		transferErr = p.TransferTeamOwner(ctx, teamID, targetID)
	}()
	close(start)
	wg.Wait()

	if (disableErr == nil) == (transferErr == nil) {
		t.Fatalf("disable=%v transfer=%v, want exactly one success", disableErr, transferErr)
	}
	u, err := p.GetUserByID(ctx, targetID)
	if err != nil {
		t.Fatal(err)
	}
	m, err := p.GetTeamMember(ctx, teamID, targetID)
	if err != nil {
		t.Fatal(err)
	}
	if u.Disabled && m.Role == RoleOwner {
		t.Fatalf("disabled owner invariant violated: user=%+v member=%+v", u, m)
	}
}

// TestPostgresMigration0011 验证 0011：恢复码表建立、meta.admin_password_hash
// 删除（Get/Set 兼容），且 Down/Up 可重入。
func TestPostgresMigration0011(t *testing.T) {
	dsn := pgDSN(t)
	ctx := context.Background()
	p, err := NewPostgres(ctx, dsn)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer p.Close()

	columnExists := func(name string) bool {
		t.Helper()
		var ok bool
		if err := p.db.QueryRowContext(ctx, `
			SELECT EXISTS (
				SELECT 1 FROM information_schema.columns
				WHERE table_schema = current_schema() AND table_name = 'teleporter_meta' AND column_name = $1
			)`, name).Scan(&ok); err != nil {
			t.Fatalf("check column %s: %v", name, err)
		}
		return ok
	}
	tableExists := func(name string) bool {
		t.Helper()
		var ok bool
		if err := p.db.QueryRowContext(ctx,
			`SELECT EXISTS (SELECT 1 FROM information_schema.tables
			 WHERE table_schema = current_schema() AND table_name = $1)`, name).Scan(&ok); err != nil {
			t.Fatalf("check table %s: %v", name, err)
		}
		return ok
	}

	if columnExists("admin_password_hash") {
		t.Fatal("0011 must drop teleporter_meta.admin_password_hash")
	}
	if !tableExists("teleporter_user_recovery_codes") {
		t.Fatal("0011 must create teleporter_user_recovery_codes")
	}
	// 缺失列容错：bootstrap 读取返回空串；写入为 no-op。
	if h, err := p.GetAdminPasswordHash(ctx); err != nil || h != "" {
		t.Fatalf("GetAdminPasswordHash after drop = %q, %v; want empty/nil", h, err)
	}
	if err := p.SetAdminPasswordHash(ctx, "legacy"); err != nil {
		t.Fatalf("SetAdminPasswordHash after drop = %v, want nil (no-op)", err)
	}

	goose.SetBaseFS(migrationsFS)
	goose.SetLogger(goose.NopLogger())
	if err := goose.SetDialect("postgres"); err != nil {
		t.Fatal(err)
	}
	if err := goose.DownTo(p.db, "migrations", 10); err != nil {
		t.Fatalf("0011 Down: %v", err)
	}
	if !columnExists("admin_password_hash") {
		t.Fatal("0011 Down must restore teleporter_meta.admin_password_hash")
	}
	if tableExists("teleporter_user_recovery_codes") {
		t.Fatal("0011 Down must drop teleporter_user_recovery_codes")
	}
	if err := goose.Up(p.db, "migrations"); err != nil {
		t.Fatalf("0011 Up again: %v", err)
	}
	if columnExists("admin_password_hash") || !tableExists("teleporter_user_recovery_codes") {
		t.Fatal("0011 re-up did not restore T2 schema")
	}
}

// TestPostgresAcceptInviteAtomic 并发接受同一邀请：成功数恰好等于 uses_left。
func TestPostgresAcceptInviteAtomic(t *testing.T) {
	dsn := pgDSN(t)
	ctx := context.Background()
	p, err := NewPostgres(ctx, dsn)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer p.Close()

	if _, err := p.db.ExecContext(ctx, `
		TRUNCATE teleporter_users, teleporter_teams, teleporter_team_members,
			teleporter_team_invites, teleporter_api_tokens RESTART IDENTITY CASCADE`); err != nil {
		t.Fatalf("reset: %v", err)
	}
	ownerID, err := p.CreateUser(ctx, User{Username: "pg-inv-owner"})
	if err != nil {
		t.Fatal(err)
	}
	teamID, err := p.CreateTeamWithOwner(ctx, Team{Slug: "pg-inv-team", Kind: TeamOrg}, ownerID)
	if err != nil {
		t.Fatal(err)
	}
	const uses, workers = 10, 40
	hash := sha256.Sum256([]byte("pg-invite-concurrent"))
	if _, err := p.CreateTeamInvite(ctx, TeamInvite{
		TeamID: teamID, Role: RoleViewer, UsesLeft: uses,
		ExpiresAt: time.Now().Add(time.Hour),
	}, hash[:]); err != nil {
		t.Fatal(err)
	}
	ids := make([]uint64, workers)
	for i := range ids {
		id, err := p.CreateUser(ctx, User{Username: fmt.Sprintf("pg-inv-user-%d", i)})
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
			if _, _, err := p.AcceptTeamInvite(ctx, hash[:], uid, time.Now(), 0, 0, false); err == nil {
				atomic.AddInt64(&ok, 1)
			}
		}(ids[i])
	}
	wg.Wait()
	if ok != uses {
		t.Fatalf("accepted = %d, want %d", ok, uses)
	}
	if members, err := p.ListTeamMembers(ctx, teamID); err != nil || len(members) != uses+1 {
		t.Fatalf("members = %d, %v, want %d", len(members), err, uses+1)
	}
}

// TestPostgresMemberCapAtomic 并发添加成员：团队行锁下成功数恰好等于剩余名额。
func TestPostgresMemberCapAtomic(t *testing.T) {
	dsn := pgDSN(t)
	ctx := context.Background()
	p, err := NewPostgres(ctx, dsn)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer p.Close()
	if _, err := p.db.ExecContext(ctx, `
		TRUNCATE teleporter_users, teleporter_teams, teleporter_team_members,
			teleporter_team_invites, teleporter_api_tokens RESTART IDENTITY CASCADE`); err != nil {
		t.Fatalf("reset: %v", err)
	}
	ownerID, err := p.CreateUser(ctx, User{Username: "pg-cap-owner"})
	if err != nil {
		t.Fatal(err)
	}
	teamID, err := p.CreateTeamWithOwner(ctx, Team{Slug: "pg-cap-team", Kind: TeamOrg}, ownerID)
	if err != nil {
		t.Fatal(err)
	}
	const maxMembers, workers = 6, 30
	ids := make([]uint64, workers)
	for i := range ids {
		id, err := p.CreateUser(ctx, User{Username: fmt.Sprintf("pg-cap-user-%d", i)})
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
			if err := p.AddTeamMemberCapped(ctx, teamID, uid, RoleViewer, maxMembers); err == nil {
				atomic.AddInt64(&ok, 1)
			}
		}(ids[i])
	}
	wg.Wait()
	if ok != maxMembers-1 {
		t.Fatalf("added = %d, want %d", ok, maxMembers-1)
	}
	if n, err := p.CountTeamMembers(ctx, teamID); err != nil || n != maxMembers {
		t.Fatalf("members = %d, %v, want %d", n, err, maxMembers)
	}
}

// TestPostgresDeleteTeamMemberRace 并发添加成员 vs 删除团队：团队行锁串行化，
// 二者不可能同时成功。
func TestPostgresDeleteTeamMemberRace(t *testing.T) {
	dsn := pgDSN(t)
	ctx := context.Background()
	p, err := NewPostgres(ctx, dsn)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer p.Close()
	if _, err := p.db.ExecContext(ctx, `
		TRUNCATE teleporter_users, teleporter_teams, teleporter_team_members,
			teleporter_team_invites, teleporter_api_tokens RESTART IDENTITY CASCADE`); err != nil {
		t.Fatalf("reset: %v", err)
	}
	for i := 0; i < 16; i++ {
		ownerID, err := p.CreateUser(ctx, User{Username: fmt.Sprintf("pg-del-owner-%d", i)})
		if err != nil {
			t.Fatal(err)
		}
		targetID, err := p.CreateUser(ctx, User{Username: fmt.Sprintf("pg-del-member-%d", i)})
		if err != nil {
			t.Fatal(err)
		}
		teamID, err := p.CreateTeamWithOwner(ctx, Team{
			Slug: fmt.Sprintf("pg-del-team-%d", i), Kind: TeamOrg,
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
			addErr = p.AddTeamMember(ctx, teamID, targetID, RoleViewer)
		}()
		go func() {
			defer wg.Done()
			<-start
			delErr = p.DeleteTeam(ctx, teamID)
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
			if _, err := p.GetTeam(ctx, teamID); !errors.Is(err, ErrNotFound) {
				t.Fatalf("iteration %d: team still present: %v", i, err)
			}
			continue
		}
		if !errors.Is(delErr, ErrNotEmpty) {
			t.Fatalf("iteration %d: delete err = %v, want ErrNotEmpty", i, delErr)
		}
		if _, err := p.GetTeamMember(ctx, teamID, targetID); err != nil {
			t.Fatalf("iteration %d: member missing after refused delete: %v", i, err)
		}
	}
}

// TestPostgresDeleteUnverifiedUsersBefore 限定清理窗口、保留已验证/近期/org owner。
func TestPostgresDeleteUnverifiedUsersBefore(t *testing.T) {
	dsn := pgDSN(t)
	ctx := context.Background()
	p, err := NewPostgres(ctx, dsn)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer p.Close()
	if _, err := p.db.ExecContext(ctx,
		`TRUNCATE teleporter_nodes, teleporter_routes, teleporter_acl, teleporter_networks, teleporter_tokens,
			teleporter_known_peers, teleporter_node_config, teleporter_relay_config,
			teleporter_users, teleporter_user_tokens, teleporter_user_recovery_codes,
			teleporter_teams, teleporter_team_members, teleporter_team_invites, teleporter_api_tokens, teleporter_audit, teleporter_audit_heads, teleporter_audit_outbox
			RESTART IDENTITY CASCADE`); err != nil {
		t.Fatalf("reset: %v", err)
	}
	now := time.Now().UTC()
	old := now.Add(-10 * 24 * time.Hour)
	staleID, staleTeamID, err := p.CreateUserWithTeamOwner(ctx, User{
		Username: "pg-stale", Email: "pg-stale@example.com", CreatedAt: old,
	}, Team{Slug: "pg-stale-personal", Kind: TeamPersonal, CreatedAt: old})
	if err != nil {
		t.Fatal(err)
	}
	verifiedID, err := p.CreateUser(ctx, User{Username: "pg-verified", EmailVerified: true, CreatedAt: old})
	if err != nil {
		t.Fatal(err)
	}
	recentID, err := p.CreateUser(ctx, User{Username: "pg-recent", CreatedAt: now})
	if err != nil {
		t.Fatal(err)
	}
	orgOwnerID, err := p.CreateUser(ctx, User{Username: "pg-org-owner", CreatedAt: old})
	if err != nil {
		t.Fatal(err)
	}
	orgTeamID, err := p.CreateTeamWithOwner(ctx, Team{Slug: "pg-org-team", Kind: TeamOrg}, orgOwnerID)
	if err != nil {
		t.Fatal(err)
	}

	n, err := p.DeleteUnverifiedUsersBefore(ctx, now.Add(-7*24*time.Hour))
	if err != nil || n != 1 {
		t.Fatalf("DeleteUnverifiedUsersBefore = %d, %v, want 1", n, err)
	}
	if _, err := p.GetUserByID(ctx, staleID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("stale user still present: %v", err)
	}
	if _, err := p.GetTeam(ctx, staleTeamID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("stale personal team still present: %v", err)
	}
	for _, id := range []uint64{verifiedID, recentID, orgOwnerID} {
		if _, err := p.GetUserByID(ctx, id); err != nil {
			t.Fatalf("user %d removed: %v", id, err)
		}
	}
	if _, err := p.GetTeam(ctx, orgTeamID); err != nil {
		t.Fatalf("org team removed: %v", err)
	}
}

// TestPostgresEnsureRelayConfigSource 验证 0006 预置默认行（source=default）
// 可被部署种子覆盖一次；之后重启种子/平台 API 修改均不被覆盖。
func TestPostgresEnsureRelayConfigSource(t *testing.T) {
	dsn := pgDSN(t)
	ctx := context.Background()
	p, err := NewPostgres(ctx, dsn)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer p.Close()

	// 复原 0006 迁移预置行：不写 source，验证 0013 的列默认值为 default。
	if _, err := p.db.ExecContext(ctx, `
		DELETE FROM teleporter_relay_config;
		INSERT INTO teleporter_relay_config (id, config)
		VALUES (1, '{"region":"default","max_reservations":4096,"circuit_duration_sec":120,"circuit_data_bytes":134217728}'::jsonb)`); err != nil {
		t.Fatalf("reset relay config: %v", err)
	}
	var source string
	if err := p.db.QueryRowContext(ctx, `SELECT source FROM teleporter_relay_config WHERE id = 1`).Scan(&source); err != nil || source != "default" {
		t.Fatalf("migration default source = %q, %v, want default", source, err)
	}

	seed := RelayConfig{Region: "deploy-1", MaxReservations: 12, CircuitDurationSec: 90, CircuitDataBytes: 2 << 20}
	created, err := p.EnsureRelayConfig(ctx, seed)
	if err != nil || !created {
		t.Fatalf("EnsureRelayConfig(seed) = %v, %v, want true", created, err)
	}
	if got, _ := p.GetRelayConfig(ctx); got != seed {
		t.Fatalf("relay config after seed = %+v, want %+v", got, seed)
	}

	// 重启（部署配置变化）不得覆盖已应用的种子。
	changed := RelayConfig{Region: "deploy-2", MaxReservations: 3, CircuitDurationSec: 30, CircuitDataBytes: 1 << 20}
	created, err = p.EnsureRelayConfig(ctx, changed)
	if err != nil || created {
		t.Fatalf("EnsureRelayConfig(restart) = %v, %v, want false", created, err)
	}
	if got, _ := p.GetRelayConfig(ctx); got != seed {
		t.Fatalf("restart seed overwrote deployment seed: %+v", got)
	}

	// 平台 API 修改（source=platform）后，重启种子同样不得覆盖。
	platform := RelayConfig{Region: "platform", MaxReservations: 11, CircuitDurationSec: 45, CircuitDataBytes: 3 << 20}
	if err := p.UpdateRelayConfig(ctx, platform); err != nil {
		t.Fatalf("UpdateRelayConfig: %v", err)
	}
	created, err = p.EnsureRelayConfig(ctx, changed)
	if err != nil || created {
		t.Fatalf("EnsureRelayConfig(after platform update) = %v, %v, want false", created, err)
	}
	if got, _ := p.GetRelayConfig(ctx); got != platform {
		t.Fatalf("platform relay config overwritten by seed: %+v", got)
	}
	if err := p.db.QueryRowContext(ctx, `SELECT source FROM teleporter_relay_config WHERE id = 1`).Scan(&source); err != nil || source != "platform" {
		t.Fatalf("source after platform update = %q, %v", source, err)
	}
}
