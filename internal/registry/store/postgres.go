package store

import (
	"context"
	"database/sql"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"

	"github.com/njarr/overlink/internal/acl"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

type Postgres struct {
	db *sql.DB
}

func NewPostgres(ctx context.Context, dsn string) (*Postgres, error) {
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		return nil, fmt.Errorf("open db: %w", err)
	}
	if err := db.PingContext(ctx); err != nil {
		db.Close()
		return nil, fmt.Errorf("connect db: %w", err)
	}
	p := &Postgres{db: db}

	goose.SetBaseFS(migrationsFS)
	goose.SetLogger(goose.NopLogger())
	if err := goose.SetDialect("postgres"); err != nil {
		db.Close()
		return nil, err
	}
	if err := goose.Up(db, "migrations"); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate: %w", err)
	}
	return p, nil
}

func (p *Postgres) Close() error {
	return p.db.Close()
}

func (p *Postgres) PutNode(ctx context.Context, n Node) (uint64, error) {
	addrs, err := json.Marshal(n.Addrs)
	if err != nil {
		return 0, err
	}
	relayAddrs, err := json.Marshal(n.RelayAddrs)
	if err != nil {
		return 0, err
	}
	subnets, err := json.Marshal(n.ReachableSubnets)
	if err != nil {
		return 0, err
	}
	vnets, err := json.Marshal(n.Vnets)
	if err != nil {
		return 0, err
	}

	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()

	_, err = tx.ExecContext(ctx, `
		INSERT INTO overlink_nodes
			(peer_id, network_id, addrs, relay_addrs, reachable_subnets, vnets, version, last_seen,
			 applied_config_revision, restart_pending)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
		ON CONFLICT (peer_id) DO UPDATE SET
			network_id = EXCLUDED.network_id,
			addrs = EXCLUDED.addrs,
			relay_addrs = EXCLUDED.relay_addrs,
			reachable_subnets = EXCLUDED.reachable_subnets,
			vnets = EXCLUDED.vnets,
			version = EXCLUDED.version,
			last_seen = EXCLUDED.last_seen,
			applied_config_revision = EXCLUDED.applied_config_revision,
			restart_pending = EXCLUDED.restart_pending`,
		n.PeerID, n.Network, addrs, relayAddrs, subnets, vnets, n.Version, n.LastSeen,
		n.AppliedConfigRevision, n.RestartPending)
	if err != nil {
		return 0, fmt.Errorf("upsert node: %w", err)
	}

	if _, err := tx.ExecContext(ctx, `DELETE FROM overlink_routes WHERE peer_id = $1`, n.PeerID); err != nil {
		return 0, fmt.Errorf("clear routes: %w", err)
	}
	for _, v := range n.Vnets {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO overlink_routes (vnet_cidr, real_subnet, peer_id, network_id) VALUES ($1, $2, $3, $4)`,
			v.Cidr, v.RealSubnet, n.PeerID, n.Network); err != nil {
			return 0, fmt.Errorf("insert route %s: %w", v.Cidr, err)
		}
	}

	var rev uint64
	if err := tx.QueryRowContext(ctx,
		`UPDATE overlink_meta SET revision = revision + 1 RETURNING revision`).Scan(&rev); err != nil {
		return 0, fmt.Errorf("bump revision: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return rev, nil
}

func (p *Postgres) TouchNode(ctx context.Context, peerID string, lastSeen time.Time, appliedConfigRev uint64, restartPending bool) error {
	res, err := p.db.ExecContext(ctx,
		`UPDATE overlink_nodes SET last_seen = $2, applied_config_revision = $3, restart_pending = $4 WHERE peer_id = $1`,
		peerID, lastSeen, appliedConfigRev, restartPending)
	if err != nil {
		return fmt.Errorf("touch node: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

func (p *Postgres) ExpireNodes(ctx context.Context, before time.Time) ([]string, error) {
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	rows, err := tx.QueryContext(ctx,
		`DELETE FROM overlink_nodes WHERE last_seen < $1 RETURNING peer_id`, before)
	if err != nil {
		return nil, fmt.Errorf("expire nodes: %w", err)
	}
	var expired []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		expired = append(expired, id)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	if len(expired) > 0 {
		if _, err := tx.ExecContext(ctx,
			`UPDATE overlink_meta SET revision = revision + 1`); err != nil {
			return nil, fmt.Errorf("bump revision: %w", err)
		}
		sort.Strings(expired)
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return expired, nil
}

func (p *Postgres) GetNode(ctx context.Context, peerID string) (Node, error) {
	row := p.db.QueryRowContext(ctx, `
		SELECT peer_id, network_id, addrs, relay_addrs, reachable_subnets, vnets, version, last_seen,
		       applied_config_revision, restart_pending
		FROM overlink_nodes WHERE peer_id = $1`, peerID)

	var (
		n                                 Node
		addrs, relayAddrs, subnets, vnets []byte
	)
	err := row.Scan(&n.PeerID, &n.Network, &addrs, &relayAddrs, &subnets, &vnets, &n.Version, &n.LastSeen,
		&n.AppliedConfigRevision, &n.RestartPending)
	if errors.Is(err, sql.ErrNoRows) {
		return Node{}, ErrNotFound
	}
	if err != nil {
		return Node{}, err
	}
	if err := decodeNodeJSON(&n, addrs, relayAddrs, subnets, vnets); err != nil {
		return Node{}, err
	}
	return n, nil
}

func (p *Postgres) ListNodes(ctx context.Context) ([]Node, error) {
	rows, err := p.db.QueryContext(ctx, `
		SELECT peer_id, network_id, addrs, relay_addrs, reachable_subnets, vnets, version, last_seen,
		       applied_config_revision, restart_pending
		FROM overlink_nodes ORDER BY peer_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []Node
	for rows.Next() {
		var (
			n                                 Node
			addrs, relayAddrs, subnets, vnets []byte
		)
		if err := rows.Scan(&n.PeerID, &n.Network, &addrs, &relayAddrs, &subnets, &vnets, &n.Version, &n.LastSeen,
			&n.AppliedConfigRevision, &n.RestartPending); err != nil {
			return nil, err
		}
		if err := decodeNodeJSON(&n, addrs, relayAddrs, subnets, vnets); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

func decodeNodeJSON(n *Node, addrs, relayAddrs, subnets, vnets []byte) error {
	if err := json.Unmarshal(addrs, &n.Addrs); err != nil {
		return fmt.Errorf("decode addrs: %w", err)
	}
	if err := json.Unmarshal(relayAddrs, &n.RelayAddrs); err != nil {
		return fmt.Errorf("decode relay_addrs: %w", err)
	}
	if err := json.Unmarshal(subnets, &n.ReachableSubnets); err != nil {
		return fmt.Errorf("decode reachable_subnets: %w", err)
	}
	if err := json.Unmarshal(vnets, &n.Vnets); err != nil {
		return fmt.Errorf("decode vnets: %w", err)
	}
	return nil
}

func (p *Postgres) DeleteNode(ctx context.Context, peerID string) error {
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	res, err := tx.ExecContext(ctx, `DELETE FROM overlink_nodes WHERE peer_id = $1`, peerID)
	if err != nil {
		return fmt.Errorf("delete node: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM overlink_routes WHERE peer_id = $1`, peerID); err != nil {
		return fmt.Errorf("delete node routes: %w", err)
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE overlink_meta SET revision = revision + 1`); err != nil {
		return fmt.Errorf("bump revision: %w", err)
	}
	return tx.Commit()
}

func (p *Postgres) Routes(ctx context.Context) ([]Route, error) {
	rows, err := p.db.QueryContext(ctx,
		`SELECT vnet_cidr, real_subnet, peer_id, network_id FROM overlink_routes ORDER BY vnet_cidr`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []Route
	for rows.Next() {
		var r Route
		if err := rows.Scan(&r.VnetCIDR, &r.Subnet, &r.PeerID, &r.Network); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (p *Postgres) Revision(ctx context.Context) (uint64, error) {
	var rev uint64
	if err := p.db.QueryRowContext(ctx, `SELECT revision FROM overlink_meta`).Scan(&rev); err != nil {
		return 0, err
	}
	return rev, nil
}

func (p *Postgres) PutRelay(ctx context.Context, r Relay) error {
	addrs, err := json.Marshal(r.Addrs)
	if err != nil {
		return err
	}
	_, err = p.db.ExecContext(ctx, `
		INSERT INTO overlink_relays (peer_id, addrs, region, max_reservations, last_seen)
		VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (peer_id) DO UPDATE SET
			addrs = EXCLUDED.addrs,
			region = EXCLUDED.region,
			max_reservations = EXCLUDED.max_reservations,
			last_seen = EXCLUDED.last_seen`,
		r.PeerID, addrs, r.Region, r.MaxReservations, r.LastSeen)
	if err != nil {
		return fmt.Errorf("upsert relay: %w", err)
	}
	return nil
}

func (p *Postgres) ExpireRelays(ctx context.Context, before time.Time) ([]string, error) {
	rows, err := p.db.QueryContext(ctx,
		`DELETE FROM overlink_relays WHERE last_seen < $1 RETURNING peer_id`, before)
	if err != nil {
		return nil, fmt.Errorf("expire relays: %w", err)
	}
	var expired []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		expired = append(expired, id)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	sort.Strings(expired)
	return expired, nil
}

func (p *Postgres) ListRelays(ctx context.Context) ([]Relay, error) {
	rows, err := p.db.QueryContext(ctx,
		`SELECT peer_id, addrs, region, max_reservations, last_seen FROM overlink_relays ORDER BY peer_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []Relay
	for rows.Next() {
		var (
			r     Relay
			addrs []byte
		)
		if err := rows.Scan(&r.PeerID, &addrs, &r.Region, &r.MaxReservations, &r.LastSeen); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(addrs, &r.Addrs); err != nil {
			return nil, fmt.Errorf("decode relay addrs: %w", err)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (p *Postgres) PutACL(ctx context.Context, rule acl.Rule) (acl.Rule, uint64, error) {
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return acl.Rule{}, 0, err
	}
	defer tx.Rollback()

	if rule.ID == 0 {
		err = tx.QueryRowContext(ctx, `
			INSERT INTO overlink_acl (network_id, source_vnet, dest_vnet, protocol, ports)
			VALUES ($1, $2, $3, $4, $5) RETURNING id`,
			rule.Network, rule.SourceVNet, rule.DestVNet, rule.Protocol, rule.Ports).Scan(&rule.ID)
		if err != nil {
			return acl.Rule{}, 0, fmt.Errorf("insert acl: %w", err)
		}
	} else {
		res, err := tx.ExecContext(ctx, `
			UPDATE overlink_acl SET network_id = $6, source_vnet = $2, dest_vnet = $3, protocol = $4, ports = $5 WHERE id = $1`,
			rule.ID, rule.SourceVNet, rule.DestVNet, rule.Protocol, rule.Ports, rule.Network)
		if err != nil {
			return acl.Rule{}, 0, fmt.Errorf("update acl: %w", err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return acl.Rule{}, 0, err
		}
		if n == 0 {
			return acl.Rule{}, 0, ErrNotFound
		}
	}

	var rev uint64
	if err := tx.QueryRowContext(ctx,
		`UPDATE overlink_meta SET revision = revision + 1 RETURNING revision`).Scan(&rev); err != nil {
		return acl.Rule{}, 0, fmt.Errorf("bump revision: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return acl.Rule{}, 0, err
	}
	return rule, rev, nil
}

func (p *Postgres) DeleteACL(ctx context.Context, id uint64) (uint64, error) {
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()

	res, err := tx.ExecContext(ctx, `DELETE FROM overlink_acl WHERE id = $1`, id)
	if err != nil {
		return 0, fmt.Errorf("delete acl: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	if n == 0 {
		return 0, ErrNotFound
	}

	var rev uint64
	if err := tx.QueryRowContext(ctx,
		`UPDATE overlink_meta SET revision = revision + 1 RETURNING revision`).Scan(&rev); err != nil {
		return 0, fmt.Errorf("bump revision: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return rev, nil
}

func (p *Postgres) ListACL(ctx context.Context) ([]acl.Rule, error) {
	rows, err := p.db.QueryContext(ctx,
		`SELECT id, network_id, source_vnet, dest_vnet, protocol, ports FROM overlink_acl ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []acl.Rule
	for rows.Next() {
		var r acl.Rule
		if err := rows.Scan(&r.ID, &r.Network, &r.SourceVNet, &r.DestVNet, &r.Protocol, &r.Ports); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (p *Postgres) CreateNetwork(ctx context.Context, n Network) error {
	if n.DefaultConfig.RenewIntervalSec == 0 && n.DefaultConfig.TunMTU == 0 {
		n.DefaultConfig = SystemDefaultConfig()
	}
	cfgJSON, err := json.Marshal(n.DefaultConfig)
	if err != nil {
		return err
	}
	res, err := p.db.ExecContext(ctx, `
		INSERT INTO overlink_networks (id, name, created_at, default_config, config_revision)
		VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (id) DO NOTHING`, n.ID, n.Name, n.CreatedAt, cfgJSON, n.ConfigRevision)
	if err != nil {
		return fmt.Errorf("create network: %w", err)
	}
	aff, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if aff == 0 {
		return ErrExists
	}
	return nil
}

func (p *Postgres) GetNetwork(ctx context.Context, id string) (Network, error) {
	var (
		n      Network
		cfgRaw []byte
	)
	err := p.db.QueryRowContext(ctx,
		`SELECT id, name, created_at, default_config, config_revision FROM overlink_networks WHERE id = $1`, id).
		Scan(&n.ID, &n.Name, &n.CreatedAt, &cfgRaw, &n.ConfigRevision)
	if errors.Is(err, sql.ErrNoRows) {
		return Network{}, ErrNotFound
	}
	if err != nil {
		return Network{}, err
	}
	if err := json.Unmarshal(cfgRaw, &n.DefaultConfig); err != nil {
		return Network{}, fmt.Errorf("decode default_config: %w", err)
	}
	return n, nil
}

func (p *Postgres) ListNetworks(ctx context.Context) ([]Network, error) {
	rows, err := p.db.QueryContext(ctx,
		`SELECT id, name, created_at, default_config, config_revision FROM overlink_networks ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []Network
	for rows.Next() {
		var (
			n      Network
			cfgRaw []byte
		)
		if err := rows.Scan(&n.ID, &n.Name, &n.CreatedAt, &cfgRaw, &n.ConfigRevision); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(cfgRaw, &n.DefaultConfig); err != nil {
			return nil, fmt.Errorf("decode default_config: %w", err)
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

func (p *Postgres) UpdateNetworkConfig(ctx context.Context, network string, cfg NodeConfig) (uint64, error) {
	cfgJSON, err := json.Marshal(cfg)
	if err != nil {
		return 0, err
	}
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()

	var rev uint64
	err = tx.QueryRowContext(ctx, `
		UPDATE overlink_networks SET default_config = $2, config_revision = config_revision + 1
		WHERE id = $1 RETURNING config_revision`, network, cfgJSON).Scan(&rev)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrNotFound
	}
	if err != nil {
		return 0, fmt.Errorf("update network config: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE overlink_meta SET revision = revision + 1`); err != nil {
		return 0, fmt.Errorf("bump revision: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return rev, nil
}

func (p *Postgres) GetNodeConfig(ctx context.Context, peerID string) (NodeConfigOverride, uint64, error) {
	var (
		cfgRaw []byte
		rev    uint64
	)
	err := p.db.QueryRowContext(ctx,
		`SELECT config, config_revision FROM overlink_node_config WHERE peer_id = $1`, peerID).
		Scan(&cfgRaw, &rev)
	if errors.Is(err, sql.ErrNoRows) {
		return NodeConfigOverride{}, 0, ErrNotFound
	}
	if err != nil {
		return NodeConfigOverride{}, 0, err
	}
	var ov NodeConfigOverride
	if err := json.Unmarshal(cfgRaw, &ov); err != nil {
		return NodeConfigOverride{}, 0, fmt.Errorf("decode node config: %w", err)
	}
	return ov, rev, nil
}

func (p *Postgres) PutNodeConfig(ctx context.Context, peerID, network string, override NodeConfigOverride) (uint64, error) {
	cfgJSON, err := json.Marshal(override)
	if err != nil {
		return 0, err
	}
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()

	var rev uint64
	err = tx.QueryRowContext(ctx, `
		INSERT INTO overlink_node_config (peer_id, network_id, config, config_revision)
		VALUES ($1, $2, $3, 1)
		ON CONFLICT (peer_id) DO UPDATE SET
			network_id = EXCLUDED.network_id,
			config = EXCLUDED.config,
			config_revision = overlink_node_config.config_revision + 1
		RETURNING config_revision`, peerID, network, cfgJSON).Scan(&rev)
	if err != nil {
		return 0, fmt.Errorf("put node config: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE overlink_meta SET revision = revision + 1`); err != nil {
		return 0, fmt.Errorf("bump revision: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return rev, nil
}

func (p *Postgres) DeleteNodeConfig(ctx context.Context, peerID string) error {
	res, err := p.db.ExecContext(ctx, `DELETE FROM overlink_node_config WHERE peer_id = $1`, peerID)
	if err != nil {
		return fmt.Errorf("delete node config: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (p *Postgres) GetRelayConfig(ctx context.Context) (RelayConfig, error) {
	var cfgRaw []byte
	err := p.db.QueryRowContext(ctx, `SELECT config FROM overlink_relay_config WHERE id = 1`).Scan(&cfgRaw)
	if errors.Is(err, sql.ErrNoRows) {
		return SystemDefaultRelayConfig(), nil
	}
	if err != nil {
		return RelayConfig{}, err
	}
	var cfg RelayConfig
	if err := json.Unmarshal(cfgRaw, &cfg); err != nil {
		return RelayConfig{}, fmt.Errorf("decode relay config: %w", err)
	}
	return cfg, nil
}

func (p *Postgres) UpdateRelayConfig(ctx context.Context, cfg RelayConfig) error {
	cfgJSON, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	_, err = p.db.ExecContext(ctx, `
		INSERT INTO overlink_relay_config (id, config) VALUES (1, $1)
		ON CONFLICT (id) DO UPDATE SET config = EXCLUDED.config`, cfgJSON)
	if err != nil {
		return fmt.Errorf("update relay config: %w", err)
	}
	return nil
}

func (p *Postgres) DeleteNetwork(ctx context.Context, id string) error {
	res, err := p.db.ExecContext(ctx, `DELETE FROM overlink_networks WHERE id = $1`, id)
	if err != nil {
		return fmt.Errorf("delete network: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (p *Postgres) CreateToken(ctx context.Context, t Token, tokenHash []byte) error {
	usedBy := t.UsedBy
	if usedBy == nil {
		usedBy = []string{}
	}
	usedByJSON, err := json.Marshal(usedBy)
	if err != nil {
		return err
	}
	res, err := p.db.ExecContext(ctx, `
		INSERT INTO overlink_tokens (id, token_hash, network_id, expires_at, uses_left, used_by, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		ON CONFLICT DO NOTHING`,
		t.ID, tokenHash, t.Network, t.ExpiresAt, t.UsesLeft, usedByJSON, t.CreatedAt)
	if err != nil {
		return fmt.Errorf("create token: %w", err)
	}
	aff, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if aff == 0 {
		return ErrExists
	}
	return nil
}

func (p *Postgres) ListTokens(ctx context.Context) ([]Token, error) {
	rows, err := p.db.QueryContext(ctx, `
		SELECT id, network_id, expires_at, uses_left, used_by, created_at
		FROM overlink_tokens ORDER BY created_at, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []Token
	for rows.Next() {
		var (
			t      Token
			usedBy []byte
		)
		if err := rows.Scan(&t.ID, &t.Network, &t.ExpiresAt, &t.UsesLeft, &usedBy, &t.CreatedAt); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(usedBy, &t.UsedBy); err != nil {
			return nil, fmt.Errorf("decode used_by: %w", err)
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (p *Postgres) ConsumeToken(ctx context.Context, tokenHash []byte, peerID string, now time.Time) (Token, error) {
	var (
		t      Token
		usedBy []byte
	)
	err := p.db.QueryRowContext(ctx, `
		UPDATE overlink_tokens
		SET uses_left = uses_left - 1, used_by = used_by || to_jsonb($2::text)
		WHERE token_hash = $1 AND uses_left > 0 AND expires_at > $3
		RETURNING id, network_id, expires_at, uses_left, used_by, created_at`,
		tokenHash, peerID, now).
		Scan(&t.ID, &t.Network, &t.ExpiresAt, &t.UsesLeft, &usedBy, &t.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		// 区分 未知/已吊销、过期与耗尽（供服务端返回精确错误码）
		var expiresAt time.Time
		var usesLeft int
		err2 := p.db.QueryRowContext(ctx,
			`SELECT expires_at, uses_left FROM overlink_tokens WHERE token_hash = $1`, tokenHash).
			Scan(&expiresAt, &usesLeft)
		if errors.Is(err2, sql.ErrNoRows) {
			return Token{}, ErrNotFound
		}
		if err2 != nil {
			return Token{}, err2
		}
		if !now.Before(expiresAt) {
			return Token{}, ErrTokenExpired
		}
		return Token{}, ErrTokenExhausted
	}
	if err != nil {
		return Token{}, fmt.Errorf("consume token: %w", err)
	}
	if err := json.Unmarshal(usedBy, &t.UsedBy); err != nil {
		return Token{}, fmt.Errorf("decode used_by: %w", err)
	}
	return t, nil
}

func (p *Postgres) DeleteToken(ctx context.Context, id string) error {
	res, err := p.db.ExecContext(ctx, `DELETE FROM overlink_tokens WHERE id = $1`, id)
	if err != nil {
		return fmt.Errorf("delete token: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (p *Postgres) PutKnownPeer(ctx context.Context, k KnownPeer) error {
	_, err := p.db.ExecContext(ctx, `
		INSERT INTO overlink_known_peers (peer_id, network_id, first_enrolled_at)
		VALUES ($1, $2, $3)
		ON CONFLICT (peer_id) DO UPDATE SET network_id = EXCLUDED.network_id`,
		k.PeerID, k.Network, k.FirstEnrolledAt)
	if err != nil {
		return fmt.Errorf("put known peer: %w", err)
	}
	return nil
}

func (p *Postgres) GetKnownPeer(ctx context.Context, peerID string) (KnownPeer, error) {
	var k KnownPeer
	err := p.db.QueryRowContext(ctx, `
		SELECT peer_id, network_id, first_enrolled_at FROM overlink_known_peers WHERE peer_id = $1`, peerID).
		Scan(&k.PeerID, &k.Network, &k.FirstEnrolledAt)
	if errors.Is(err, sql.ErrNoRows) {
		return KnownPeer{}, ErrNotFound
	}
	if err != nil {
		return KnownPeer{}, err
	}
	return k, nil
}

func (p *Postgres) DeleteKnownPeer(ctx context.Context, peerID string) error {
	res, err := p.db.ExecContext(ctx, `DELETE FROM overlink_known_peers WHERE peer_id = $1`, peerID)
	if err != nil {
		return fmt.Errorf("delete known peer: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (p *Postgres) ListKnownPeers(ctx context.Context) ([]KnownPeer, error) {
	rows, err := p.db.QueryContext(ctx, `
		SELECT peer_id, network_id, first_enrolled_at FROM overlink_known_peers ORDER BY peer_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []KnownPeer
	for rows.Next() {
		var k KnownPeer
		if err := rows.Scan(&k.PeerID, &k.Network, &k.FirstEnrolledAt); err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

func (p *Postgres) CreateVnetSegment(ctx context.Context, seg VnetSegment) error {
	var created any
	if !seg.CreatedAt.IsZero() {
		created = seg.CreatedAt
	}
	res, err := p.db.ExecContext(ctx, `
		INSERT INTO overlink_vnet_segments (cidr, parent_id, owner_type, owner_id, created_at)
		VALUES ($1, $2, $3, $4, COALESCE($5, now()))
		ON CONFLICT (owner_type, owner_id) DO NOTHING`,
		seg.Cidr, seg.ParentID, seg.OwnerType, seg.OwnerID, created)
	if err != nil {
		return fmt.Errorf("create vnet segment: %w", err)
	}
	aff, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if aff == 0 {
		return ErrExists
	}
	return nil
}

func (p *Postgres) GetVnetSegmentByOwner(ctx context.Context, ownerType, ownerID string) (VnetSegment, error) {
	var (
		seg    VnetSegment
		parent sql.NullInt64
	)
	err := p.db.QueryRowContext(ctx, `
		SELECT id, cidr, parent_id, owner_type, owner_id, created_at
		FROM overlink_vnet_segments WHERE owner_type = $1 AND owner_id = $2`, ownerType, ownerID).
		Scan(&seg.ID, &seg.Cidr, &parent, &seg.OwnerType, &seg.OwnerID, &seg.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return VnetSegment{}, ErrNotFound
	}
	if err != nil {
		return VnetSegment{}, err
	}
	if parent.Valid {
		pid := uint64(parent.Int64)
		seg.ParentID = &pid
	}
	return seg, nil
}

func (p *Postgres) ListVnetSegments(ctx context.Context) ([]VnetSegment, error) {
	rows, err := p.db.QueryContext(ctx, `
		SELECT id, cidr, parent_id, owner_type, owner_id, created_at
		FROM overlink_vnet_segments ORDER BY cidr`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []VnetSegment
	for rows.Next() {
		var (
			seg    VnetSegment
			parent sql.NullInt64
		)
		if err := rows.Scan(&seg.ID, &seg.Cidr, &parent, &seg.OwnerType, &seg.OwnerID, &seg.CreatedAt); err != nil {
			return nil, err
		}
		if parent.Valid {
			pid := uint64(parent.Int64)
			seg.ParentID = &pid
		}
		out = append(out, seg)
	}
	return out, rows.Err()
}

func (p *Postgres) UpdateVnetSegment(ctx context.Context, ownerType, ownerID, cidr string) error {
	res, err := p.db.ExecContext(ctx,
		`UPDATE overlink_vnet_segments SET cidr = $3 WHERE owner_type = $1 AND owner_id = $2`,
		ownerType, ownerID, cidr)
	if err != nil {
		return fmt.Errorf("update vnet segment: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (p *Postgres) DeleteVnetSegment(ctx context.Context, ownerType, ownerID string) error {
	res, err := p.db.ExecContext(ctx,
		`DELETE FROM overlink_vnet_segments WHERE owner_type = $1 AND owner_id = $2`, ownerType, ownerID)
	if err != nil {
		return fmt.Errorf("delete vnet segment: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (p *Postgres) GetAdminPasswordHash(ctx context.Context) (string, error) {
	var h string
	if err := p.db.QueryRowContext(ctx,
		`SELECT admin_password_hash FROM overlink_meta`).Scan(&h); err != nil {
		return "", fmt.Errorf("get admin password hash: %w", err)
	}
	return h, nil
}

func (p *Postgres) SetAdminPasswordHash(ctx context.Context, hash string) error {
	res, err := p.db.ExecContext(ctx,
		`UPDATE overlink_meta SET admin_password_hash = $1`, hash)
	if err != nil {
		return fmt.Errorf("set admin password hash: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("set admin password hash: meta row missing")
	}
	return nil
}
