package store

import (
	"context"
	"crypto/sha256"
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
	dsn := os.Getenv("OVERLINK_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("set OVERLINK_TEST_PG_DSN to run postgres store tests")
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
		`TRUNCATE overlink_nodes, overlink_routes, overlink_acl, overlink_networks, overlink_tokens,
			overlink_known_peers, overlink_node_config, overlink_relay_config,
			overlink_users, overlink_user_tokens, overlink_teams, overlink_team_members,
			overlink_team_invites, overlink_api_tokens, overlink_audit
			RESTART IDENTITY CASCADE;
		 UPDATE overlink_meta SET revision = 0`); err != nil {
		t.Fatalf("reset: %v", err)
	}
	testStoreBehavior(t, p)
	testCappedLimits(t, p)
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
		`TRUNCATE overlink_tokens, overlink_networks, overlink_teams, overlink_users RESTART IDENTITY CASCADE`); err != nil {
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
	hash := sha256.Sum256([]byte("ol-enr-concurrent-pg"))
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
	if _, err := p.db.ExecContext(ctx, `DELETE FROM overlink_networks`); err != nil {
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
		`INSERT INTO overlink_networks (id, name) VALUES ('live', 'live')`,
		`INSERT INTO overlink_nodes (peer_id, last_seen, network_id) VALUES
			('peer-live', now(), 'live'), ('peer-orphan', now(), 'gone')`,
		`INSERT INTO overlink_routes (vnet_cidr, real_subnet, peer_id, network_id) VALUES
			('10.1.0.0/24', '192.168.1.0/24', 'peer-live', 'live'),
			('10.2.0.0/24', '192.168.2.0/24', 'peer-orphan', 'gone')`,
		`INSERT INTO overlink_acl (source_vnet, dest_vnet, network_id) VALUES
			('*', '*', 'live'), ('*', '*', 'gone')`,
		`INSERT INTO overlink_tokens (id, token_hash, network_id, expires_at, uses_left) VALUES
			('tok-live', '\x01', 'live', now() + interval '1 hour', 1),
			('tok-orphan', '\x02', 'gone', now() + interval '1 hour', 1)`,
		`INSERT INTO overlink_known_peers (peer_id, network_id) VALUES
			('peer-live', 'live'), ('peer-orphan', 'gone')`,
		`INSERT INTO overlink_node_config (peer_id, network_id) VALUES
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
		{"nodes", `SELECT count(*) FROM overlink_nodes`, 1},
		{"routes", `SELECT count(*) FROM overlink_routes`, 1},
		{"acl", `SELECT count(*) FROM overlink_acl`, 1},
		{"tokens", `SELECT count(*) FROM overlink_tokens`, 1},
		{"known_peers", `SELECT count(*) FROM overlink_known_peers`, 1},
		{"node_config", `SELECT count(*) FROM overlink_node_config`, 1},
		{"networks", `SELECT count(*) FROM overlink_networks WHERE id = 'live' AND team_id IS NOT NULL`, 1},
		{"default team", `SELECT count(*) FROM overlink_teams WHERE slug = 'default'`, 1},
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
		`TRUNCATE overlink_nodes, overlink_routes, overlink_acl, overlink_networks, overlink_tokens,
			overlink_known_peers, overlink_node_config, overlink_relay_config,
			overlink_users, overlink_user_tokens, overlink_teams, overlink_team_members,
			overlink_team_invites, overlink_api_tokens, overlink_audit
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
