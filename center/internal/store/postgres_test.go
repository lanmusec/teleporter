package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"strings"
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

func resetPostgresStore(t *testing.T, p *Postgres) {
	t.Helper()
	if _, err := p.db.ExecContext(context.Background(),
		`TRUNCATE teleporter_nodes, teleporter_proxy_acl, teleporter_client_devices,
			teleporter_networks, teleporter_gateway_invites,
			teleporter_known_peers, teleporter_node_config, teleporter_relay_config,
			teleporter_users, teleporter_network_members,
			teleporter_audit, teleporter_audit_heads, teleporter_audit_outbox,
			teleporter_overlay_state
			RESTART IDENTITY CASCADE;
		 UPDATE teleporter_meta SET revision = 0, device_revocation_epoch = 0`); err != nil {
		t.Fatalf("reset: %v", err)
	}
}

func TestPostgresStore(t *testing.T) {
	p, err := NewPostgres(context.Background(), pgDSN(t))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer p.Close()

	resetPostgresStore(t, p)
	testStoreBehavior(t, p)
}

// TestPostgresProxyEraNodesCompatible 保证 overlay-only store 能直接连接代理
// 时代的 schema：旧列保留但不参与读写，旧行可读、可续期、可被通用 Node 覆盖。
func TestPostgresProxyEraNodesCompatible(t *testing.T) {
	ctx := context.Background()
	p, err := NewPostgres(ctx, pgDSN(t))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer p.Close()

	resetPostgresStore(t, p)
	ownerID, err := p.CreateUser(ctx, User{Username: "legacy-node-owner"})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	if err := p.CreateNetwork(ctx, Network{ID: "legacy-node-net", Name: "Legacy", OwnerUserID: ownerID}); err != nil {
		t.Fatalf("CreateNetwork: %v", err)
	}
	net, err := p.GetNetworkByID(ctx, "legacy-node-net")
	if err != nil {
		t.Fatalf("GetNetworkByID: %v", err)
	}

	legacySeen := time.Now().UTC().Add(-time.Minute).Truncate(time.Microsecond)
	addrs, _ := json.Marshal([]string{"/ip4/192.168.31.90/udp/45001/quic-v1"})
	relayAddrs, _ := json.Marshal([]string{"/ip4/192.168.31.90/udp/47011/quic-v1"})
	egress, _ := json.Marshal([]string{"192.168.31.0/24"})
	if _, err := p.db.ExecContext(ctx, `
		INSERT INTO teleporter_nodes
			(peer_id, network_uid, addrs, relay_addrs, egress_cidrs,
			 proxy_enabled, proxy_protocol, version, last_seen)
		VALUES ($1, $2, $3, $4, $5, TRUE, 'socks5', 'proxy-1.0', $6)`,
		"peer-legacy", net.UID, addrs, relayAddrs, egress, legacySeen); err != nil {
		t.Fatalf("insert proxy-era node: %v", err)
	}

	node, err := p.GetNode(ctx, "peer-legacy")
	if err != nil {
		t.Fatalf("GetNode(proxy-era row): %v", err)
	}
	if node.NetworkUID != net.UID || len(node.Addrs) != 1 || len(node.RelayAddrs) != 1 ||
		node.Version != "proxy-1.0" || !node.LastSeen.Equal(legacySeen) {
		t.Fatalf("proxy-era node read = %+v", node)
	}
	nodes, err := p.ListNodes(ctx)
	if err != nil || len(nodes) != 1 || nodes[0].PeerID != "peer-legacy" {
		t.Fatalf("ListNodes(proxy-era row) = %+v, %v", nodes, err)
	}

	touched := time.Now().UTC().Truncate(time.Microsecond)
	if err := p.TouchNodeSeen(ctx, "peer-legacy", touched); err != nil {
		t.Fatalf("TouchNodeSeen: %v", err)
	}
	if node, err = p.GetNode(ctx, "peer-legacy"); err != nil || !node.LastSeen.Equal(touched) {
		t.Fatalf("node after touch = %+v, %v", node, err)
	}

	// Only generic columns are written on upsert; dormant proxy columns keep
	// their proxy-era values so a future migration can still inspect them.
	upserted := Node{
		PeerID:     "peer-legacy",
		NetworkUID: net.UID,
		Addrs:      []string{"/ip4/127.0.0.1/udp/45001/quic-v1"},
		RelayAddrs: []string{"/ip4/127.0.0.1/udp/47011/quic-v1"},
		Version:    "overlay-poc",
		LastSeen:   time.Now().UTC().Truncate(time.Microsecond),
	}
	if _, err := p.PutNode(ctx, upserted); err != nil {
		t.Fatalf("PutNode over proxy-era row: %v", err)
	}
	var proxyEnabled bool
	var proxyProtocol, egressFirst string
	if err := p.db.QueryRowContext(ctx, `
		SELECT proxy_enabled, proxy_protocol, egress_cidrs->>0
		FROM teleporter_nodes WHERE peer_id = 'peer-legacy'`).
		Scan(&proxyEnabled, &proxyProtocol, &egressFirst); err != nil {
		t.Fatalf("query dormant proxy columns: %v", err)
	}
	if !proxyEnabled || proxyProtocol != "socks5" || egressFirst != "192.168.31.0/24" {
		t.Fatalf("dormant proxy columns changed: enabled=%v protocol=%q egress=%q",
			proxyEnabled, proxyProtocol, egressFirst)
	}

	if _, err := p.PutNode(ctx, Node{
		PeerID:     "peer-overlay",
		NetworkUID: net.UID,
		Version:    "overlay-poc",
		LastSeen:   time.Now().UTC(),
	}); err != nil {
		t.Fatalf("PutNode(new overlay node): %v", err)
	}
	nodes, err = p.ListNodes(ctx)
	if err != nil || len(nodes) != 2 {
		t.Fatalf("ListNodes after overlay write = %+v, %v", nodes, err)
	}
}

// TestPostgresGatewayInviteRedeemAtomic 并发兑换同一邀请只允许一个 PeerID 成功。
func TestPostgresGatewayInviteRedeemAtomic(t *testing.T) {
	ctx := context.Background()
	p, err := NewPostgres(ctx, pgDSN(t))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer p.Close()

	resetPostgresStore(t, p)
	ownerID, err := p.CreateUser(ctx, User{Username: "atomic-owner"})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.CreateNetwork(ctx, Network{ID: "net-atomic", OwnerUserID: ownerID}); err != nil {
		t.Fatal(err)
	}
	net, err := p.GetNetworkByID(ctx, "net-atomic")
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256([]byte("tp-enr-concurrent-pg"))
	if err := p.CreateGatewayInvite(ctx, GatewayInvite{ID: "inv-pg", NetworkUID: net.UID, ExpiresAt: time.Now().Add(time.Hour), CreatedAt: time.Now()}, hash[:]); err != nil {
		t.Fatal(err)
	}
	const workers = 40
	var wg sync.WaitGroup
	var ok int64
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if _, err := p.RedeemGatewayInvite(ctx, hash[:], fmt.Sprintf("peer-%d", i), time.Now()); err == nil {
				atomic.AddInt64(&ok, 1)
			}
		}(i)
	}
	wg.Wait()
	if ok != 1 {
		t.Fatalf("successful redemptions = %d, want 1", ok)
	}
	if invites, _ := p.ListGatewayInvites(ctx, net.UID, time.Now()); len(invites) != 0 {
		t.Fatalf("invite remains after redemption: %+v", invites)
	}
	if peers, _ := p.ListKnownPeers(ctx); len(peers) != 1 {
		t.Fatalf("known peers = %+v, want exactly one", peers)
	}
}

func TestPostgresMigration0021GatewayInvites(t *testing.T) {
	dsn := pgDSN(t)
	db := setUpTo16(t, createMigrationDB(t, dsn))
	ctx := context.Background()

	goose.SetBaseFS(migrationsFS)
	goose.SetLogger(goose.NopLogger())
	if err := goose.SetDialect("postgres"); err != nil {
		t.Fatalf("goose dialect: %v", err)
	}
	if err := goose.UpTo(db, "migrations", 20); err != nil {
		t.Fatalf("migrate to 0020: %v", err)
	}

	userID := mustQueryID(t, db,
		`INSERT INTO teleporter_users (username, password_hash, role) VALUES ('invite-owner', 'h', 'admin') RETURNING id`)
	netUID := mustQueryID(t, db, `
		INSERT INTO teleporter_networks (id, name, owner_user_id)
		VALUES ('net-invite', 'Invite', $1) RETURNING uid`, userID)
	mustExec(t, db, `
		INSERT INTO teleporter_tokens (id, token_hash, network_uid, expires_at, uses_left)
		VALUES ('tok-legacy', '\x0102'::bytea, $1, now() + interval '1 hour', 2)`, netUID)

	if err := goose.UpTo(db, "migrations", 21); err != nil {
		t.Fatalf("migrate to 0021: %v", err)
	}
	var inviteTable, tokenTable sql.NullString
	if err := db.QueryRowContext(ctx, `
		SELECT to_regclass('teleporter_gateway_invites')::text,
		       to_regclass('teleporter_tokens')::text`).Scan(&inviteTable, &tokenTable); err != nil {
		t.Fatal(err)
	}
	if !inviteTable.Valid || tokenTable.Valid {
		t.Fatalf("after 0021: invites=%v tokens=%v", inviteTable, tokenTable)
	}
	mustExec(t, db, `
		INSERT INTO teleporter_gateway_invites (id, secret_hash, network_uid, created_by, expires_at)
		VALUES ('inv-mig', '\x0304'::bytea, $1, $2, now() + interval '30 minutes')`, netUID, userID)

	if err := goose.DownTo(db, "migrations", 20); err != nil {
		t.Fatalf("rollback to 0020: %v", err)
	}
	if err := db.QueryRowContext(ctx, `
		SELECT to_regclass('teleporter_gateway_invites')::text,
		       to_regclass('teleporter_tokens')::text`).Scan(&inviteTable, &tokenTable); err != nil {
		t.Fatal(err)
	}
	if inviteTable.Valid || !tokenTable.Valid {
		t.Fatalf("after rollback: invites=%v tokens=%v", inviteTable, tokenTable)
	}
	var oldTokens int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM teleporter_tokens`).Scan(&oldTokens); err != nil {
		t.Fatal(err)
	}
	if oldTokens != 0 {
		t.Fatalf("old token table should be recreated empty, got %d rows", oldTokens)
	}
	mustExec(t, db, `
		INSERT INTO teleporter_tokens (id, token_hash, network_uid, expires_at, uses_left)
		VALUES ('tok-after-down', '\x0506'::bytea, $1, now() + interval '1 hour', 1)`, netUID)
}

func TestPostgresLastAdminConcurrent(t *testing.T) {
	ctx := context.Background()
	p, err := NewPostgres(ctx, pgDSN(t))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer p.Close()

	resetPostgresStore(t, p)
	testLastAdminConcurrent(t, p)
}

// createMigrationDB 在临时 PG 实例中创建一个独立数据库（不触碰运行栈数据库），
// 返回其 DSN；测试结束 DROP DATABASE。
func createMigrationDB(t *testing.T, baseDSN string) string {
	t.Helper()
	u, err := url.Parse(baseDSN)
	if err != nil || u.Scheme == "" || u.Host == "" {
		t.Fatalf("TELEPORTER_TEST_PG_DSN must be a URL (postgres://...), got %q: %v", baseDSN, err)
	}
	admin, err := sql.Open("pgx", baseDSN)
	if err != nil {
		t.Fatalf("open admin db: %v", err)
	}
	name := fmt.Sprintf("mig17_%d", time.Now().UnixNano())
	if _, err := admin.ExecContext(context.Background(), `CREATE DATABASE `+name); err != nil {
		admin.Close()
		t.Fatalf("create test database: %v", err)
	}
	t.Cleanup(func() {
		_, _ = admin.ExecContext(context.Background(), `DROP DATABASE IF EXISTS `+name+` WITH (FORCE)`)
		_ = admin.Close()
	})
	u.Path = "/" + name
	return u.String()
}

// setUpTo16 在测试数据库上回放 0001..0016。
func setUpTo16(t *testing.T, dsn string) *sql.DB {
	t.Helper()
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatalf("open migration db: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	goose.SetBaseFS(migrationsFS)
	goose.SetLogger(goose.NopLogger())
	if err := goose.SetDialect("postgres"); err != nil {
		t.Fatalf("goose dialect: %v", err)
	}
	if err := goose.UpTo(db, "migrations", 16); err != nil {
		t.Fatalf("migrate to 0016: %v", err)
	}
	return db
}

func migrateTo17(t *testing.T, db *sql.DB) error {
	t.Helper()
	goose.SetBaseFS(migrationsFS)
	goose.SetLogger(goose.NopLogger())
	if err := goose.SetDialect("postgres"); err != nil {
		t.Fatalf("goose dialect: %v", err)
	}
	return goose.UpTo(db, "migrations", 17)
}

func migrateTo18(t *testing.T, db *sql.DB) error {
	t.Helper()
	goose.SetBaseFS(migrationsFS)
	goose.SetLogger(goose.NopLogger())
	if err := goose.SetDialect("postgres"); err != nil {
		t.Fatalf("goose dialect: %v", err)
	}
	return goose.UpTo(db, "migrations", 18)
}

func mustExec(t *testing.T, db *sql.DB, q string, args ...any) {
	t.Helper()
	if _, err := db.ExecContext(context.Background(), q, args...); err != nil {
		t.Fatalf("exec %q: %v", q, err)
	}
}

func mustQueryID(t *testing.T, db *sql.DB, q string, args ...any) uint64 {
	t.Helper()
	var id uint64
	if err := db.QueryRowContext(context.Background(), q, args...).Scan(&id); err != nil {
		t.Fatalf("query %q: %v", q, err)
	}
	return id
}

func TestPostgresMigration0017DataMapping(t *testing.T) {
	dsn := pgDSN(t)
	db := setUpTo16(t, createMigrationDB(t, dsn))
	ctx := context.Background()

	// —— 0016 存量数据：团队/成员/网络（跨团队 slug 冲突）/节点/令牌/审计 ——
	ownerID := mustQueryID(t, db,
		`INSERT INTO teleporter_users (username, password_hash) VALUES ('owner-default', 'h') RETURNING id`)
	memberID := mustQueryID(t, db,
		`INSERT INTO teleporter_users (username, password_hash) VALUES ('member-default', 'h') RETURNING id`)
	ownerBID := mustQueryID(t, db,
		`INSERT INTO teleporter_users (username, password_hash) VALUES ('owner-team-b', 'h') RETURNING id`)
	memberBID := mustQueryID(t, db,
		`INSERT INTO teleporter_users (username, password_hash) VALUES ('member-team-b', 'h') RETURNING id`)

	defaultTeam := mustQueryID(t, db,
		`INSERT INTO teleporter_teams (slug, name, kind) VALUES ('default', '默认团队', 'org') RETURNING id`)
	teamB := mustQueryID(t, db,
		`INSERT INTO teleporter_teams (slug, name, kind) VALUES ('team-b', 'Team B', 'org') RETURNING id`)
	mustExec(t, db, `INSERT INTO teleporter_team_members (team_id, user_id, role) VALUES
		($1, $2, 'owner'), ($1, $3, 'viewer'), ($4, $5, 'owner'), ($4, $6, 'operator')`,
		defaultTeam, ownerID, memberID, teamB, ownerBID, memberBID)

	var netAUID, netBUID, netCUID uint64
	if err := db.QueryRowContext(ctx,
		`INSERT INTO teleporter_networks (id, name, team_id) VALUES ('dup', 'A', $1) RETURNING uid`, defaultTeam).
		Scan(&netAUID); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx,
		`INSERT INTO teleporter_networks (id, name, team_id) VALUES ('dup', 'B', $1) RETURNING uid`, teamB).
		Scan(&netBUID); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx,
		`INSERT INTO teleporter_networks (id, name, team_id) VALUES ('unique-b', 'C', $1) RETURNING uid`, teamB).
		Scan(&netCUID); err != nil {
		t.Fatal(err)
	}
	mustExec(t, db, `INSERT INTO teleporter_nodes (peer_id, network_uid, last_seen) VALUES ('peer-mig', $1, now())`, netBUID)
	mustExec(t, db, `INSERT INTO teleporter_tokens (id, token_hash, network_uid, expires_at, uses_left)
		VALUES ('tok-mig', '\x01'::bytea, $1, now() + interval '1 hour', 1)`, netBUID)
	mustExec(t, db, `INSERT INTO teleporter_peerings (network_a_uid, network_b_uid, status)
		VALUES ($1, $2, 'pending')`, netAUID, netBUID)
	mustExec(t, db, `INSERT INTO teleporter_audit
		(at, scope, team_id, actor, roles, method, action, target, detail, ip, hash_version)
		VALUES (now(), 'team', $1, 'old', '[]', 'POST', 'old.action', 't', '{}', '', 1)`, defaultTeam)
	mustExec(t, db, `INSERT INTO teleporter_audit_heads (scope, scope_id, last_seq) VALUES ('team', $1, 1)`, defaultTeam)

	if err := migrateTo17(t, db); err != nil {
		t.Fatalf("migrate 0017: %v", err)
	}

	// slug 冲突：uid 最小者保留，另一者改为 left(slug,23)-uid。
	type netRow struct {
		UID   uint64
		ID    string
		Owner uint64
	}
	rows, err := db.QueryContext(ctx,
		`SELECT uid, id, owner_user_id FROM teleporter_networks ORDER BY uid`)
	if err != nil {
		t.Fatal(err)
	}
	var nets []netRow
	for rows.Next() {
		var n netRow
		if err := rows.Scan(&n.UID, &n.ID, &n.Owner); err != nil {
			t.Fatal(err)
		}
		nets = append(nets, n)
	}
	rows.Close()
	if len(nets) != 3 {
		t.Fatalf("networks = %+v", nets)
	}
	if nets[0].ID != "dup" {
		t.Fatalf("first duplicate slug kept = %q, want dup", nets[0].ID)
	}
	if want := fmt.Sprintf("dup-%d", netBUID); nets[1].ID != want {
		t.Fatalf("renamed slug = %q, want %q", nets[1].ID, want)
	}
	if nets[2].ID != "unique-b" {
		t.Fatalf("unique slug = %q", nets[2].ID)
	}
	for _, n := range nets {
		if n.Owner != ownerID {
			t.Fatalf("network %d owner = %d, want bootstrap default owner %d", n.UID, n.Owner, ownerID)
		}
	}

	// 原团队 owner -> admin；非 owner -> user。
	roleOf := func(id uint64) string {
		var role string
		if err := db.QueryRowContext(ctx, `SELECT role FROM teleporter_users WHERE id=$1`, id).Scan(&role); err != nil {
			t.Fatal(err)
		}
		return role
	}
	if roleOf(ownerID) != UserRoleAdmin || roleOf(ownerBID) != UserRoleAdmin {
		t.Fatalf("former team owners not promoted: %s/%s", roleOf(ownerID), roleOf(ownerBID))
	}
	if roleOf(memberID) != UserRoleUser || roleOf(memberBID) != UserRoleUser {
		t.Fatalf("members should remain user")
	}

	// 原非 owner 成员 -> 只读网络成员（owner 除外）。
	type memberRow struct {
		NetworkUID uint64
		UserID     uint64
	}
	rows, err = db.QueryContext(ctx,
		`SELECT network_uid, user_id FROM teleporter_network_members ORDER BY network_uid, user_id`)
	if err != nil {
		t.Fatal(err)
	}
	var members []memberRow
	for rows.Next() {
		var m memberRow
		if err := rows.Scan(&m.NetworkUID, &m.UserID); err != nil {
			t.Fatal(err)
		}
		members = append(members, m)
	}
	rows.Close()
	want := []memberRow{{netAUID, memberID}, {netBUID, memberBID}, {netCUID, memberBID}}
	if len(members) != len(want) {
		t.Fatalf("members = %+v, want %+v", members, want)
	}
	for i := range want {
		if members[i] != want[i] {
			t.Fatalf("members[%d] = %+v, want %+v", i, members[i], want[i])
		}
	}

	// 保留数据：节点/令牌。
	var nodeCount, tokenCount int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM teleporter_nodes WHERE peer_id='peer-mig'`).Scan(&nodeCount); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM teleporter_tokens WHERE id='tok-mig'`).Scan(&tokenCount); err != nil {
		t.Fatal(err)
	}
	if nodeCount != 1 || tokenCount != 1 {
		t.Fatalf("retained node/token = %d/%d", nodeCount, tokenCount)
	}

	// 审计重置：空表、单一全局链（无 scope/team_id，hash_version 默认 2）。
	var auditCount, headCount int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM teleporter_audit`).Scan(&auditCount); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM teleporter_audit_heads`).Scan(&headCount); err != nil {
		t.Fatal(err)
	}
	if auditCount != 0 || headCount != 0 {
		t.Fatalf("audit reset failed: rows=%d heads=%d", auditCount, headCount)
	}
	for _, col := range []string{"scope", "team_id"} {
		var n int
		if err := db.QueryRowContext(ctx, `
			SELECT count(*) FROM information_schema.columns
			WHERE table_schema = current_schema() AND table_name='teleporter_audit' AND column_name=$1`, col).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 0 {
			t.Fatalf("teleporter_audit still has column %s", col)
		}
	}
	var auditDefault string
	if err := db.QueryRowContext(ctx, `
		SELECT COALESCE(column_default, '') FROM information_schema.columns
		WHERE table_schema = current_schema() AND table_name='teleporter_audit' AND column_name='hash_version'`).
		Scan(&auditDefault); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(auditDefault, "2") {
		t.Fatalf("hash_version default = %q, want 2", auditDefault)
	}

	// 旧表删除。
	for _, table := range []string{
		"teleporter_teams", "teleporter_team_members", "teleporter_team_invites",
		"teleporter_api_tokens", "teleporter_platform_admins", "teleporter_user_tokens",
		"teleporter_user_recovery_codes", "teleporter_user_identities", "teleporter_peerings",
	} {
		var reg sql.NullString
		if err := db.QueryRowContext(ctx, `SELECT to_regclass($1)::text`, table).Scan(&reg); err != nil {
			t.Fatal(err)
		}
		if reg.Valid {
			t.Fatalf("obsolete table %s still exists", table)
		}
	}

	// 用户列清理 + role 列。
	var obsoleteCols int
	if err := db.QueryRowContext(ctx, `
		SELECT count(*) FROM information_schema.columns
		WHERE table_schema = current_schema() AND table_name='teleporter_users'
		  AND column_name IN ('email','display_name','email_verified','totp_enabled','totp_secret')`).Scan(&obsoleteCols); err != nil {
		t.Fatal(err)
	}
	if obsoleteCols != 0 {
		t.Fatalf("teleporter_users still has %d obsolete columns", obsoleteCols)
	}
	var roleCols int
	if err := db.QueryRowContext(ctx, `
		SELECT count(*) FROM information_schema.columns
		WHERE table_schema = current_schema() AND table_name='teleporter_users' AND column_name='role'`).Scan(&roleCols); err != nil {
		t.Fatal(err)
	}
	if roleCols != 1 {
		t.Fatal("teleporter_users.role missing")
	}

	// networks 团队/placement 列删除，slug 全局唯一。
	for _, col := range []string{"team_id", "vnet_placement", "placement_locked"} {
		var n int
		if err := db.QueryRowContext(ctx, `
			SELECT count(*) FROM information_schema.columns
			WHERE table_schema = current_schema() AND table_name='teleporter_networks' AND column_name=$1`, col).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 0 {
			t.Fatalf("teleporter_networks still has column %s", col)
		}
	}
	if _, err := db.ExecContext(ctx,
		`INSERT INTO teleporter_networks (id, name, owner_user_id) VALUES ('dup', 'again', $1)`, ownerID); err == nil {
		t.Fatal("global unique network slug not enforced")
	}

	// relay_config.source 删除。
	var sourceCols int
	if err := db.QueryRowContext(ctx, `
		SELECT count(*) FROM information_schema.columns
		WHERE table_schema = current_schema() AND table_name='teleporter_relay_config' AND column_name='source'`).Scan(&sourceCols); err != nil {
		t.Fatal(err)
	}
	if sourceCols != 0 {
		t.Fatal("teleporter_relay_config.source still exists")
	}
}

func TestPostgresMigration0017NetworksWithoutUsers(t *testing.T) {
	dsn := pgDSN(t)
	db := setUpTo16(t, createMigrationDB(t, dsn))

	// 有网络但完全无用户：迁移必须显式失败并提示恢复备份。
	teamID := mustQueryID(t, db,
		`INSERT INTO teleporter_teams (slug, name, kind) VALUES ('default', '默认团队', 'org') RETURNING id`)
	mustExec(t, db, `INSERT INTO teleporter_networks (id, name, team_id) VALUES ('orphan', 'Orphan', $1)`, teamID)

	err := migrateTo17(t, db)
	if err == nil {
		t.Fatal("0017 must fail when networks exist but no users")
	}
	if !strings.Contains(err.Error(), "networks exist but no users") {
		t.Fatalf("unexpected migration error: %v", err)
	}
}

func TestPostgresMigration0018ProxyMode(t *testing.T) {
	dsn := pgDSN(t)
	db := setUpTo16(t, createMigrationDB(t, dsn))
	ctx := context.Background()

	if err := migrateTo17(t, db); err != nil {
		t.Fatalf("migrate 0017: %v", err)
	}

	userID := mustQueryID(t, db,
		`INSERT INTO teleporter_users (username, password_hash, role) VALUES ('owner-mig', 'h', 'admin') RETURNING id`)
	netUID := mustQueryID(t, db, `
		INSERT INTO teleporter_networks (id, name, owner_user_id, default_config)
		VALUES ('net-mig', 'Migration', $1,
		        '{"reachable_subnets":null,"renew_interval_sec":20,"tun_mtu":1350,"mss_clamp":true,"datapath_enabled":true,"region":"","max_reservations":4096,"circuit_duration_sec":120,"circuit_data_bytes":134217728}'::jsonb)
		RETURNING uid`, userID)
	mustExec(t, db, `
		INSERT INTO teleporter_nodes (peer_id, network_uid, reachable_subnets, vnets, last_seen)
		VALUES ('peer-mig', $1, '["192.168.1.0/24"]'::jsonb,
		        '[{"real_subnet":"192.168.1.0/24","vnet_cidr":"10.240.0.0/24","gateway_vip":"10.240.0.1"}]'::jsonb,
		        now())`, netUID)
	mustExec(t, db, `
		INSERT INTO teleporter_node_config (peer_id, network_uid, config, config_revision)
		VALUES ('peer-mig', $1,
		        '{"reachable_subnets":["192.168.7.0/24"],"tun_mtu":1200,"mss_clamp":false,"datapath_enabled":false,"renew_interval_sec":33}'::jsonb,
		        3)`, netUID)
	mustExec(t, db, `
		INSERT INTO teleporter_routes (vnet_cidr, real_subnet, peer_id, network_uid)
		VALUES ('10.240.0.0/24', '192.168.1.0/24', 'peer-mig', $1)`, netUID)
	mustExec(t, db, `
		INSERT INTO teleporter_acl (network_uid, source_vnet, dest_vnet, protocol, ports)
		VALUES ($1, '10.240.0.0/24', '10.240.1.0/24', 'tcp', '80')`, netUID)

	if err := migrateTo18(t, db); err != nil {
		t.Fatalf("migrate 0018: %v", err)
	}

	var egress, overrideEgress string
	var defaultEgress sql.NullString
	if err := db.QueryRowContext(ctx,
		`SELECT n.egress_cidrs->>0,
		        (SELECT default_config->'egress_cidrs'->>0 FROM teleporter_networks WHERE uid = n.network_uid),
		        (SELECT config->'egress_cidrs'->>0 FROM teleporter_node_config WHERE peer_id = 'peer-mig')
		 FROM teleporter_nodes n WHERE n.peer_id = 'peer-mig'`).Scan(&egress, &defaultEgress, &overrideEgress); err != nil {
		t.Fatalf("query migrated egress: %v", err)
	}
	if egress != "192.168.1.0/24" || defaultEgress.Valid || overrideEgress != "192.168.7.0/24" {
		t.Fatalf("egress node=%q default=%q override=%q", egress, defaultEgress.String, overrideEgress)
	}

	var staleKeys, hasProxy, hasVnets, routesGone, aclGone bool
	if err := db.QueryRowContext(ctx, `
		SELECT default_config ? 'tun_mtu' OR default_config ? 'mss_clamp'
		       OR default_config ? 'datapath_enabled' OR default_config ? 'reachable_subnets',
		       default_config ? 'proxy_max_streams',
		       EXISTS (SELECT 1 FROM information_schema.columns
		               WHERE table_name = 'teleporter_nodes' AND column_name = 'vnets'),
		       to_regclass('teleporter_routes') IS NULL,
		       to_regclass('teleporter_acl') IS NULL
		FROM teleporter_networks WHERE uid = $1`, netUID).Scan(&staleKeys, &hasProxy, &hasVnets, &routesGone, &aclGone); err != nil {
		t.Fatalf("query schema: %v", err)
	}
	if staleKeys || !hasProxy || hasVnets || !routesGone || !aclGone {
		t.Fatalf("schema staleKeys=%v proxy=%v vnets=%v routesGone=%v aclGone=%v",
			staleKeys, hasProxy, hasVnets, routesGone, aclGone)
	}

	var overrideStale bool
	if err := db.QueryRowContext(ctx,
		`SELECT config ? 'tun_mtu' OR config ? 'mss_clamp' OR config ? 'datapath_enabled'
		 FROM teleporter_node_config WHERE peer_id='peer-mig'`).Scan(&overrideStale); err != nil {
		t.Fatal(err)
	}
	if overrideStale {
		t.Fatal("node config override retained TUN keys")
	}

	var devices, proxyRules, epoch uint64
	if err := db.QueryRowContext(ctx, `
		SELECT (SELECT count(*) FROM teleporter_client_devices),
		       (SELECT count(*) FROM teleporter_proxy_acl),
		       device_revocation_epoch
		FROM teleporter_meta`).Scan(&devices, &proxyRules, &epoch); err != nil {
		t.Fatalf("query new tables: %v", err)
	}
	if devices != 0 || proxyRules != 0 || epoch != 0 {
		t.Fatalf("new tables not empty: devices=%d proxy_rules=%d epoch=%d", devices, proxyRules, epoch)
	}
}
