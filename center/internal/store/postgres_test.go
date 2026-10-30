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
		`TRUNCATE teleporter_nodes, teleporter_client_devices,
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

// TestPostgresProxyEraNodesCompatible ensures the overlay-only store can connect
// directly to the proxy-era schema: legacy columns are kept but not used for
// reads/writes, and legacy rows can be read, renewed, and overwritten by a plain Node.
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

// TestPostgresGatewayInviteRedeemAtomic verifies concurrent redemption of the same invite lets only one PeerID succeed.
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

func TestPostgresMigration0023DisplayNames(t *testing.T) {
	dsn := pgDSN(t)
	db := setUpTo16(t, createMigrationDB(t, dsn))
	ctx := context.Background()

	goose.SetBaseFS(migrationsFS)
	goose.SetLogger(goose.NopLogger())
	if err := goose.SetDialect("postgres"); err != nil {
		t.Fatalf("goose dialect: %v", err)
	}
	if err := goose.UpTo(db, "migrations", 22); err != nil {
		t.Fatalf("migrate to 0022: %v", err)
	}

	userID := mustQueryID(t, db,
		`INSERT INTO teleporter_users (username, password_hash, role) VALUES ('display-mig', 'h', 'admin') RETURNING id`)
	netA := mustQueryID(t, db, `
		INSERT INTO teleporter_networks (id, name, owner_user_id)
		VALUES ('display-mig-a', 'A', $1) RETURNING uid`, userID)
	netB := mustQueryID(t, db, `
		INSERT INTO teleporter_networks (id, name, owner_user_id)
		VALUES ('display-mig-b', 'B', $1) RETURNING uid`, userID)
	mustExec(t, db, `
		INSERT INTO teleporter_relays (peer_id, addrs, region, max_reservations, last_seen)
		VALUES ('display-relay-a', '[]'::jsonb, 'tokyo', 1, now()),
		       ('display-relay-b', '[]'::jsonb, 'osaka', 1, now())`)
	mustExec(t, db, `
		INSERT INTO teleporter_gateway_invites (id, secret_hash, network_uid, created_by, expires_at)
		VALUES ('display-inv-a1', '\x0101'::bytea, $1, $2, now() + interval '1 hour'),
		       ('display-inv-b1', '\x0102'::bytea, $3, $2, now() + interval '1 hour')`, netA, userID, netB)
	mustExec(t, db, `
		INSERT INTO teleporter_known_peers (peer_id, network_uid, first_enrolled_at)
		VALUES ('display-known-a1', $1, now()), ('display-known-b1', $2, now())`, netA, netB)

	if err := goose.UpTo(db, "migrations", 23); err != nil {
		t.Fatalf("migrate to 0023: %v", err)
	}

	// Existing rows get the empty, unnamed state.
	for table, want := range map[string]int{
		"teleporter_relays": 2, "teleporter_gateway_invites": 2, "teleporter_known_peers": 2,
	} {
		var unnamed int
		if err := db.QueryRowContext(ctx,
			`SELECT count(*) FROM `+table+` WHERE display_name = ''`).Scan(&unnamed); err != nil {
			t.Fatalf("count unnamed %s: %v", table, err)
		}
		if unnamed != want {
			t.Fatalf("%s unnamed rows = %d, want %d", table, unnamed, want)
		}
	}

	// Relay names are globally unique (case-insensitive); empty names do not occupy one.
	mustExec(t, db, `UPDATE teleporter_relays SET display_name = 'Edge' WHERE peer_id = 'display-relay-a'`)
	if err := mustExecErr(t, db, `
		INSERT INTO teleporter_relays (peer_id, addrs, region, max_reservations, last_seen, display_name)
		VALUES ('display-relay-c', '[]'::jsonb, '', 1, now(), 'EDGE')`); constraintName(err) != "teleporter_relays_display_name_unique" {
		t.Fatalf("relay duplicate name err = %v", err)
	}
	mustExec(t, db, `
		INSERT INTO teleporter_relays (peer_id, addrs, region, max_reservations, last_seen, display_name)
		VALUES ('display-relay-d', '[]'::jsonb, '', 1, now(), ''),
		       ('display-relay-e', '[]'::jsonb, '', 1, now(), '')`)

	// Gateway names are unique within each network (case-insensitive) and may repeat across networks.
	mustExec(t, db, `UPDATE teleporter_gateway_invites SET display_name = 'Gate' WHERE id = 'display-inv-a1'`)
	if err := mustExecErr(t, db, `
		INSERT INTO teleporter_gateway_invites (id, secret_hash, network_uid, created_by, expires_at, display_name)
		VALUES ('display-inv-a2', '\x0103'::bytea, $1, $2, now() + interval '1 hour', 'gate')`, netA, userID); constraintName(err) != "teleporter_gateway_invites_display_name_unique" {
		t.Fatalf("invite duplicate name err = %v", err)
	}
	mustExec(t, db, `
		INSERT INTO teleporter_gateway_invites (id, secret_hash, network_uid, created_by, expires_at, display_name)
		VALUES ('display-inv-b2', '\x0104'::bytea, $1, $2, now() + interval '1 hour', 'Gate')`, netB, userID)
	mustExec(t, db, `UPDATE teleporter_known_peers SET display_name = 'Site' WHERE peer_id = 'display-known-a1'`)
	if err := mustExecErr(t, db, `
		INSERT INTO teleporter_known_peers (peer_id, network_uid, first_enrolled_at, display_name)
		VALUES ('display-known-a2', $1, now(), 'SITE')`, netA); constraintName(err) != "teleporter_known_peers_display_name_unique" {
		t.Fatalf("known peer duplicate name err = %v", err)
	}
	mustExec(t, db, `
		INSERT INTO teleporter_known_peers (peer_id, network_uid, first_enrolled_at, display_name)
		VALUES ('display-known-b2', $1, now(), 'Site')`, netB)

	// Running Up again is a no-op.
	if err := goose.UpTo(db, "migrations", 23); err != nil {
		t.Fatalf("repeat migrate to 0023: %v", err)
	}
	var relayName string
	if err := db.QueryRowContext(ctx,
		`SELECT display_name FROM teleporter_relays WHERE peer_id = 'display-relay-a'`).Scan(&relayName); err != nil {
		t.Fatal(err)
	}
	if relayName != "Edge" {
		t.Fatalf("repeat migration changed relay name = %q", relayName)
	}

	// Down removes the name columns and indexes but keeps other column/row data.
	if err := goose.DownTo(db, "migrations", 22); err != nil {
		t.Fatalf("rollback to 0022: %v", err)
	}
	for _, index := range []string{
		"teleporter_relays_display_name_unique",
		"teleporter_gateway_invites_display_name_unique",
		"teleporter_known_peers_display_name_unique",
	} {
		var reg sql.NullString
		if err := db.QueryRowContext(ctx, `SELECT to_regclass($1)::text`, index).Scan(&reg); err != nil {
			t.Fatal(err)
		}
		if reg.Valid {
			t.Fatalf("index %s survived down", index)
		}
	}
	for _, column := range []struct{ table, name string }{
		{"teleporter_relays", "display_name"},
		{"teleporter_gateway_invites", "display_name"},
		{"teleporter_known_peers", "display_name"},
	} {
		var n int
		if err := db.QueryRowContext(ctx, `
			SELECT count(*) FROM information_schema.columns
			WHERE table_schema = current_schema() AND table_name = $1 AND column_name = $2`,
			column.table, column.name).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 0 {
			t.Fatalf("%s.%s survived down", column.table, column.name)
		}
	}
	var relayCount int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM teleporter_relays`).Scan(&relayCount); err != nil {
		t.Fatal(err)
	}
	if relayCount != 4 {
		t.Fatalf("relays after down = %d, want 4", relayCount)
	}

	// Up succeeds again and names restart from the empty, unnamed state.
	if err := goose.UpTo(db, "migrations", 23); err != nil {
		t.Fatalf("re-migrate to 0023: %v", err)
	}
	if err := db.QueryRowContext(ctx,
		`SELECT display_name FROM teleporter_relays WHERE peer_id = 'display-relay-a'`).Scan(&relayName); err != nil {
		t.Fatal(err)
	}
	if relayName != "" {
		t.Fatalf("relay name after re-migration = %q, want empty", relayName)
	}
}

// mustExecErr executes SQL expected to fail and returns its error.
func mustExecErr(t *testing.T, db *sql.DB, q string, args ...any) error {
	t.Helper()
	_, err := db.ExecContext(context.Background(), q, args...)
	if err == nil {
		t.Fatalf("exec %q unexpectedly succeeded", q)
	}
	return err
}

func TestPostgresMigration0022OverlayAccessGrants(t *testing.T) {
	dsn := pgDSN(t)
	db := setUpTo16(t, createMigrationDB(t, dsn))
	ctx := context.Background()

	goose.SetBaseFS(migrationsFS)
	goose.SetLogger(goose.NopLogger())
	if err := goose.SetDialect("postgres"); err != nil {
		t.Fatalf("goose dialect: %v", err)
	}
	if err := goose.UpTo(db, "migrations", 21); err != nil {
		t.Fatalf("migrate to 0021: %v", err)
	}

	const legacyState = `{
		"version": 2,
		"revision": 42,
		"gateways": [
			{"network_uid": 100, "peer_id": "peer-a", "prefixes": [], "allowed_targets": ["192.168.1.10", "192.168.1.11"]},
			{"network_uid": 100, "peer_id": "peer-b", "prefixes": []}
		],
		"clients": [],
		"targets": [
			{"id": 1, "network_uid": 100, "name": "a-nas", "real_prefix": "192.168.1.10/32"},
			{"id": 2, "network_uid": 100, "name": "b-nas", "real_prefix": "192.168.1.11/32"}
		],
		"next_target_id": 3
	}`
	mustExec(t, db, `
		INSERT INTO teleporter_overlay_state (id, revision, state, updated_at)
		VALUES (1, 7, $1::jsonb, '2026-01-02 03:04:05+00')`, legacyState)
	var updatedBefore time.Time
	if err := db.QueryRowContext(ctx,
		`SELECT updated_at FROM teleporter_overlay_state WHERE id = 1`).Scan(&updatedBefore); err != nil {
		t.Fatal(err)
	}

	if err := goose.UpTo(db, "migrations", 22); err != nil {
		t.Fatalf("migrate to 0022: %v", err)
	}
	version, revision, updatedAt, state := readOverlayState(t, db)
	if version != "3" {
		t.Fatalf("version = %q, want 3", version)
	}
	if revision != 7 || !updatedAt.Equal(updatedBefore) {
		t.Fatalf("revision/updated_at = %d/%s, want 7/%s", revision, updatedAt, updatedBefore)
	}
	for _, legacy := range []string{"targets", "next_target_id"} {
		if _, ok := state[legacy]; ok {
			t.Fatalf("legacy key %q survived migration: %+v", legacy, state)
		}
	}
	grants, ok := state["access_grants"].([]any)
	if !ok || len(grants) != 2 {
		t.Fatalf("access_grants = %#v", state["access_grants"])
	}
	if first := grants[0].(map[string]any); first["name"] != "a-nas" {
		t.Fatalf("access grants lost order: %+v", grants)
	}
	if second := grants[1].(map[string]any); second["name"] != "b-nas" {
		t.Fatalf("access grants lost order: %+v", grants)
	}
	if next, _ := state["next_access_grant_id"].(float64); next != 3 {
		t.Fatalf("next_access_grant_id = %#v, want 3", state["next_access_grant_id"])
	}
	gateways, ok := state["gateways"].([]any)
	if !ok || len(gateways) != 2 {
		t.Fatalf("gateways = %#v", state["gateways"])
	}
	if gateways[0].(map[string]any)["peer_id"] != "peer-a" ||
		gateways[1].(map[string]any)["peer_id"] != "peer-b" {
		t.Fatalf("gateway order changed: %+v", gateways)
	}
	allowed, ok := gateways[0].(map[string]any)["allowed_real_addresses"].([]any)
	if !ok || len(allowed) != 2 || allowed[0] != "192.168.1.10" || allowed[1] != "192.168.1.11" {
		t.Fatalf("allowed_real_addresses = %#v", gateways[0])
	}
	if _, ok := gateways[0].(map[string]any)["allowed_targets"]; ok {
		t.Fatalf("legacy gateway allowlist survived: %+v", gateways[0])
	}
	if _, ok := gateways[1].(map[string]any)["allowed_real_addresses"]; ok {
		t.Fatalf("absent gateway allowlist became present: %+v", gateways[1])
	}

	// Re-running the migration is a no-op.
	if err := goose.UpTo(db, "migrations", 22); err != nil {
		t.Fatalf("repeat migrate to 0022: %v", err)
	}
	_, _, _, repeated := readOverlayState(t, db)
	if !jsonEqual(t, state, repeated) {
		t.Fatalf("repeated migration changed state:\nfirst:  %+v\nsecond: %+v", state, repeated)
	}

	if err := goose.DownTo(db, "migrations", 21); err != nil {
		t.Fatalf("rollback to 0021: %v", err)
	}
	version, revision, updatedAt, state = readOverlayState(t, db)
	if version != "2" || revision != 7 || !updatedAt.Equal(updatedBefore) {
		t.Fatalf("after down: version/revision/updated_at = %q/%d/%s", version, revision, updatedAt)
	}
	targets, ok := state["targets"].([]any)
	if !ok || len(targets) != 2 || targets[0].(map[string]any)["name"] != "a-nas" {
		t.Fatalf("targets after down = %#v", state["targets"])
	}
	gateways = state["gateways"].([]any)
	if _, ok := gateways[0].(map[string]any)["allowed_targets"]; !ok {
		t.Fatalf("allowed_targets missing after down: %+v", gateways[0])
	}
	if _, ok := gateways[0].(map[string]any)["allowed_real_addresses"]; ok {
		t.Fatalf("new gateway allowlist survived down: %+v", gateways[0])
	}
	if _, ok := state["next_target_id"]; !ok {
		t.Fatalf("next_target_id missing after down: %+v", state)
	}
	for _, key := range []string{"access_grants", "next_access_grant_id"} {
		if _, ok := state[key]; ok {
			t.Fatalf("new key %q survived down: %+v", key, state)
		}
	}
}

func TestPostgresMigration0022RejectsUnknownVersion(t *testing.T) {
	dsn := pgDSN(t)
	db := setUpTo16(t, createMigrationDB(t, dsn))
	ctx := context.Background()

	goose.SetBaseFS(migrationsFS)
	goose.SetLogger(goose.NopLogger())
	if err := goose.SetDialect("postgres"); err != nil {
		t.Fatalf("goose dialect: %v", err)
	}
	if err := goose.UpTo(db, "migrations", 21); err != nil {
		t.Fatalf("migrate to 0021: %v", err)
	}
	mustExec(t, db, `
		INSERT INTO teleporter_overlay_state (id, revision, state)
		VALUES (1, 7, '{"version":9,"targets":[]}'::jsonb)`)

	if err := goose.UpTo(db, "migrations", 22); err == nil || !strings.Contains(err.Error(), "unsupported overlay state version") {
		t.Fatalf("unknown version migration error = %v", err)
	}
	var gooseVersion int64
	if err := db.QueryRowContext(ctx,
		`SELECT version_id FROM goose_db_version ORDER BY id DESC LIMIT 1`).Scan(&gooseVersion); err != nil {
		t.Fatal(err)
	}
	if gooseVersion != 21 {
		t.Fatalf("goose version after failed migration = %d, want 21", gooseVersion)
	}
	version, revision, _, state := readOverlayState(t, db)
	if version != "9" || revision != 7 {
		t.Fatalf("state changed after failed migration: version=%q revision=%d %+v", version, revision, state)
	}
	if _, ok := state["targets"]; !ok {
		t.Fatalf("legacy state lost after failed migration: %+v", state)
	}
}

func TestPostgresMigration0022NoRow(t *testing.T) {
	dsn := pgDSN(t)
	db := setUpTo16(t, createMigrationDB(t, dsn))
	ctx := context.Background()

	goose.SetBaseFS(migrationsFS)
	goose.SetLogger(goose.NopLogger())
	if err := goose.SetDialect("postgres"); err != nil {
		t.Fatalf("goose dialect: %v", err)
	}
	if err := goose.UpTo(db, "migrations", 21); err != nil {
		t.Fatalf("migrate to 0021: %v", err)
	}
	if err := goose.UpTo(db, "migrations", 22); err != nil {
		t.Fatalf("migrate empty overlay state to 0022: %v", err)
	}
	var rows int
	if err := db.QueryRowContext(ctx,
		`SELECT count(*) FROM teleporter_overlay_state`).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows != 0 {
		t.Fatalf("overlay state rows = %d, want 0", rows)
	}
}

func TestPostgresMigration0024NetworkWideAccessGrants(t *testing.T) {
	dsn := pgDSN(t)
	db := setUpTo16(t, createMigrationDB(t, dsn))
	ctx := context.Background()

	goose.SetBaseFS(migrationsFS)
	goose.SetLogger(goose.NopLogger())
	if err := goose.SetDialect("postgres"); err != nil {
		t.Fatalf("goose dialect: %v", err)
	}
	if err := goose.UpTo(db, "migrations", 23); err != nil {
		t.Fatalf("migrate to 0023: %v", err)
	}
	const v3State = `{
		"version": 3,
		"revision": 42,
		"gateways": [],
		"clients": [],
		"access_grants": [
			{"id": 1, "network_uid": 100, "name": "a-nas", "real_prefix": "192.168.1.10/32",
			 "gateway_peer_id": "peer-a", "allowed_user_ids": [2, 3],
			 "permissions": [{"protocol": "tcp", "ports": "443"}], "enabled": true},
			{"id": 2, "network_uid": 100, "name": "b-nas", "real_prefix": "192.168.1.11/32",
			 "allowed_user_ids": [3],
			 "permissions": [{"protocol": "icmp"}], "enabled": false}
		],
		"next_access_grant_id": 3
	}`
	mustExec(t, db, `
		INSERT INTO teleporter_overlay_state (id, revision, state, updated_at)
		VALUES (1, 7, $1::jsonb, '2026-01-02 03:04:05+00')`, v3State)
	var updatedBefore time.Time
	if err := db.QueryRowContext(ctx,
		`SELECT updated_at FROM teleporter_overlay_state WHERE id = 1`).Scan(&updatedBefore); err != nil {
		t.Fatal(err)
	}

	if err := goose.UpTo(db, "migrations", 24); err != nil {
		t.Fatalf("migrate to 0024: %v", err)
	}
	version, revision, updatedAt, state := readOverlayState(t, db)
	if version != "4" {
		t.Fatalf("version = %q, want 4", version)
	}
	if revision != 7 || !updatedAt.Equal(updatedBefore) {
		t.Fatalf("revision/updated_at = %d/%s, want 7/%s", revision, updatedAt, updatedBefore)
	}
	grants, ok := state["access_grants"].([]any)
	if !ok || len(grants) != 2 {
		t.Fatalf("access_grants = %#v", state["access_grants"])
	}
	for i, wantName := range []string{"a-nas", "b-nas"} {
		grant := grants[i].(map[string]any)
		if grant["name"] != wantName {
			t.Fatalf("access grant %d = %#v, want name %q", i, grant, wantName)
		}
		if _, ok := grant["allowed_user_ids"]; ok {
			t.Fatalf("access grant %d still contains allowed_user_ids: %#v", i, grant)
		}
	}
	if first := grants[0].(map[string]any); first["gateway_peer_id"] != "peer-a" ||
		first["enabled"] != true {
		t.Fatalf("access grant metadata changed: %#v", first)
	}
	if next, _ := state["next_access_grant_id"].(float64); next != 3 {
		t.Fatalf("next_access_grant_id = %#v, want 3", state["next_access_grant_id"])
	}
}

func TestPostgresMigration0024RejectsUnknownVersion(t *testing.T) {
	dsn := pgDSN(t)
	db := setUpTo16(t, createMigrationDB(t, dsn))
	ctx := context.Background()

	goose.SetBaseFS(migrationsFS)
	goose.SetLogger(goose.NopLogger())
	if err := goose.SetDialect("postgres"); err != nil {
		t.Fatalf("goose dialect: %v", err)
	}
	if err := goose.UpTo(db, "migrations", 23); err != nil {
		t.Fatalf("migrate to 0023: %v", err)
	}
	mustExec(t, db, `
		INSERT INTO teleporter_overlay_state (id, revision, state)
		VALUES (1, 7, '{"version":9,"access_grants":[]}'::jsonb)`)

	if err := goose.UpTo(db, "migrations", 24); err == nil || !strings.Contains(err.Error(), "unsupported overlay state version") {
		t.Fatalf("unknown version migration error = %v", err)
	}
	var gooseVersion int64
	if err := db.QueryRowContext(ctx,
		`SELECT version_id FROM goose_db_version ORDER BY id DESC LIMIT 1`).Scan(&gooseVersion); err != nil {
		t.Fatal(err)
	}
	if gooseVersion != 23 {
		t.Fatalf("goose version after failed migration = %d, want 23", gooseVersion)
	}
	version, revision, _, state := readOverlayState(t, db)
	if version != "9" || revision != 7 {
		t.Fatalf("state changed after failed migration: version=%q revision=%d %+v", version, revision, state)
	}
}

func TestPostgresMigration0024RejectsPerUserV4(t *testing.T) {
	dsn := pgDSN(t)
	db := setUpTo16(t, createMigrationDB(t, dsn))

	goose.SetBaseFS(migrationsFS)
	goose.SetLogger(goose.NopLogger())
	if err := goose.SetDialect("postgres"); err != nil {
		t.Fatalf("goose dialect: %v", err)
	}
	if err := goose.UpTo(db, "migrations", 23); err != nil {
		t.Fatalf("migrate to 0023: %v", err)
	}
	mustExec(t, db, `
		INSERT INTO teleporter_overlay_state (id, revision, state)
		VALUES (1, 7, '{"version":4,"access_grants":[{"id":1,"network_uid":100,"real_prefix":"192.168.1.10/32","allowed_user_ids":[3],"permissions":[],"enabled":true}]}'::jsonb)`)

	if err := goose.UpTo(db, "migrations", 24); err == nil || !strings.Contains(err.Error(), "version 4 still contains allowed_user_ids") {
		t.Fatalf("per-user v4 migration error = %v", err)
	}
}

func TestPostgresMigration0024NoRow(t *testing.T) {
	dsn := pgDSN(t)
	db := setUpTo16(t, createMigrationDB(t, dsn))
	ctx := context.Background()

	goose.SetBaseFS(migrationsFS)
	goose.SetLogger(goose.NopLogger())
	if err := goose.SetDialect("postgres"); err != nil {
		t.Fatalf("goose dialect: %v", err)
	}
	if err := goose.UpTo(db, "migrations", 24); err != nil {
		t.Fatalf("migrate empty overlay state to 0024: %v", err)
	}
	var rows int
	if err := db.QueryRowContext(ctx,
		`SELECT count(*) FROM teleporter_overlay_state`).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows != 0 {
		t.Fatalf("overlay state rows = %d, want 0", rows)
	}
}

func TestPostgresNewPostgresMigratesBeforeLoad(t *testing.T) {
	dsn := createMigrationDB(t, pgDSN(t))
	db := setUpTo16(t, dsn)
	ctx := context.Background()

	goose.SetBaseFS(migrationsFS)
	goose.SetLogger(goose.NopLogger())
	if err := goose.SetDialect("postgres"); err != nil {
		t.Fatalf("goose dialect: %v", err)
	}
	if err := goose.UpTo(db, "migrations", 21); err != nil {
		t.Fatalf("migrate to 0021: %v", err)
	}
	mustExec(t, db, `
		INSERT INTO teleporter_overlay_state (id, revision, state)
		VALUES (1, 5, '{"version":2,"revision":5,"access_grants":[],"targets":[{"id":1,"name":"nas"}],"next_target_id":2}'::jsonb)`)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	p, err := NewPostgres(ctx, dsn)
	if err != nil {
		t.Fatalf("NewPostgres: %v", err)
	}
	defer p.Close()
	revision, state, err := p.LoadOverlayState(ctx)
	if err != nil {
		t.Fatalf("LoadOverlayState: %v", err)
	}
	if revision != 5 {
		t.Fatalf("revision = %d, want 5", revision)
	}
	var loaded map[string]any
	if err := json.Unmarshal(state, &loaded); err != nil {
		t.Fatalf("unmarshal migrated state: %v", err)
	}
	if loaded["version"] != float64(4) {
		t.Fatalf("loaded version = %#v, want 4", loaded["version"])
	}
	grants, ok := loaded["access_grants"].([]any)
	if !ok || len(grants) != 1 || grants[0].(map[string]any)["name"] != "nas" {
		t.Fatalf("loaded access_grants = %#v", loaded["access_grants"])
	}
	if _, ok := grants[0].(map[string]any)["allowed_user_ids"]; ok {
		t.Fatalf("loaded access grant still contains allowed_user_ids: %#v", grants[0])
	}
	if _, ok := loaded["targets"]; ok {
		t.Fatalf("loaded legacy targets: %+v", loaded)
	}
}

func readOverlayState(t *testing.T, db *sql.DB) (version string, revision uint64, updatedAt time.Time, state map[string]any) {
	t.Helper()
	var raw []byte
	if err := db.QueryRowContext(context.Background(),
		`SELECT state->>'version', revision, updated_at, state
		 FROM teleporter_overlay_state WHERE id = 1`).Scan(&version, &revision, &updatedAt, &raw); err != nil {
		t.Fatalf("read overlay state: %v", err)
	}
	if err := json.Unmarshal(raw, &state); err != nil {
		t.Fatalf("unmarshal overlay state %s: %v", raw, err)
	}
	return version, revision, updatedAt, state
}

func jsonEqual(t *testing.T, a, b map[string]any) bool {
	t.Helper()
	left, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	right, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	return string(left) == string(right)
}

func TestPostgresDisplayNames(t *testing.T) {
	ctx := context.Background()
	p, err := NewPostgres(ctx, pgDSN(t))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer p.Close()

	resetPostgresStore(t, p)
	testStoreDisplayNames(t, p)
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

// createMigrationDB creates a separate database in the temporary PG instance
// (without touching the runtime database) and returns its DSN; DROP DATABASE on test end.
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

// setUpTo16 replays migrations 0001..0016 on the test database.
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

	// —— 0016 existing data: teams/members/networks (cross-team slug conflict)/nodes/tokens/audit ——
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

	// Slug conflict: the smallest uid keeps its slug, the other becomes left(slug,23)-uid.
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

	// Former team owners -> admin; non-owners -> user.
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

	// Former non-owner members -> read-only network members (owners excluded).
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

	// Retained data: nodes/tokens.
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

	// Audit reset: empty tables, a single global chain (no scope/team_id, hash_version defaults to 2).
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

	// Obsolete tables are dropped.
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

	// User columns cleaned up + role column.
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

	// networks team/placement columns dropped; slug is globally unique.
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

	// relay_config.source is dropped.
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

	// Networks exist but there are no users at all: the migration must fail explicitly and suggest restoring a backup.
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

	var staleKeys, hasProxy, hasVnets, routesGone, aclGone, proxyACLGone bool
	if err := db.QueryRowContext(ctx, `
		SELECT default_config ? 'tun_mtu' OR default_config ? 'mss_clamp'
		       OR default_config ? 'datapath_enabled' OR default_config ? 'reachable_subnets',
		       default_config ? 'proxy_max_streams',
		       EXISTS (SELECT 1 FROM information_schema.columns
		               WHERE table_name = 'teleporter_nodes' AND column_name = 'vnets'),
		       to_regclass('teleporter_routes') IS NULL,
		       to_regclass('teleporter_acl') IS NULL,
		       to_regclass('teleporter_proxy_acl') IS NULL
		FROM teleporter_networks WHERE uid = $1`, netUID).Scan(
		&staleKeys, &hasProxy, &hasVnets, &routesGone, &aclGone, &proxyACLGone); err != nil {
		t.Fatalf("query schema: %v", err)
	}
	if staleKeys || !hasProxy || hasVnets || !routesGone || !aclGone || !proxyACLGone {
		t.Fatalf("schema staleKeys=%v proxy=%v vnets=%v routesGone=%v aclGone=%v proxyACLGone=%v",
			staleKeys, hasProxy, hasVnets, routesGone, aclGone, proxyACLGone)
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

	var devices, epoch uint64
	if err := db.QueryRowContext(ctx, `
		SELECT (SELECT count(*) FROM teleporter_client_devices),
		       device_revocation_epoch
		FROM teleporter_meta`).Scan(&devices, &epoch); err != nil {
		t.Fatalf("query new tables: %v", err)
	}
	if devices != 0 || epoch != 0 {
		t.Fatalf("new tables not empty: devices=%d epoch=%d", devices, epoch)
	}
}
