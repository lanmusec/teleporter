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

type scanner interface {
	Scan(dest ...any) error
}

func nullUint64(v uint64) any {
	if v == 0 {
		return nil
	}
	return v
}

func uint64OrZero(n sql.NullInt64) uint64 {
	if !n.Valid {
		return 0
	}
	return uint64(n.Int64)
}

// —— 网络 ——

const networkColumns = `uid, id, team_id, name, created_at, default_config, config_revision`

func scanNetwork(row scanner) (Network, error) {
	var (
		n      Network
		cfgRaw []byte
	)
	if err := row.Scan(&n.UID, &n.ID, &n.TeamID, &n.Name, &n.CreatedAt, &cfgRaw, &n.ConfigRevision); err != nil {
		return Network{}, err
	}
	if len(cfgRaw) > 0 {
		if err := json.Unmarshal(cfgRaw, &n.DefaultConfig); err != nil {
			return Network{}, fmt.Errorf("decode default_config: %w", err)
		}
	}
	return n, nil
}

func (p *Postgres) CreateNetwork(ctx context.Context, n Network) error {
	if n.TeamID == 0 || n.ID == "" {
		return ErrInvalidArgument
	}
	if n.DefaultConfig.RenewIntervalSec == 0 && n.DefaultConfig.TunMTU == 0 {
		n.DefaultConfig = SystemDefaultConfig()
	}
	if n.CreatedAt.IsZero() {
		n.CreatedAt = time.Now()
	}
	cfgJSON, err := json.Marshal(n.DefaultConfig)
	if err != nil {
		return err
	}
	res, err := p.db.ExecContext(ctx, `
		INSERT INTO overlink_networks (id, team_id, name, created_at, default_config, config_revision)
		VALUES ($1, $2, $3, $4, $5, $6)
		ON CONFLICT (team_id, id) DO NOTHING`,
		n.ID, n.TeamID, n.Name, n.CreatedAt, cfgJSON, n.ConfigRevision)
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

func (p *Postgres) CreateNetworkCapped(ctx context.Context, n Network, max int) error {
	if n.TeamID == 0 || n.ID == "" {
		return ErrInvalidArgument
	}
	if n.DefaultConfig.RenewIntervalSec == 0 && n.DefaultConfig.TunMTU == 0 {
		n.DefaultConfig = SystemDefaultConfig()
	}
	if n.CreatedAt.IsZero() {
		n.CreatedAt = time.Now()
	}
	cfgJSON, err := json.Marshal(n.DefaultConfig)
	if err != nil {
		return err
	}
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var got uint64
	err = tx.QueryRowContext(ctx,
		`SELECT id FROM overlink_teams WHERE id = $1 FOR UPDATE`, n.TeamID).Scan(&got)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	var count int
	if err := tx.QueryRowContext(ctx,
		`SELECT count(*) FROM overlink_networks WHERE team_id = $1`, n.TeamID).Scan(&count); err != nil {
		return err
	}
	if max > 0 && count >= max {
		return ErrLimit
	}
	res, err := tx.ExecContext(ctx, `
		INSERT INTO overlink_networks (id, team_id, name, created_at, default_config, config_revision)
		VALUES ($1, $2, $3, $4, $5, $6)
		ON CONFLICT (team_id, id) DO NOTHING`,
		n.ID, n.TeamID, n.Name, n.CreatedAt, cfgJSON, n.ConfigRevision)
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
	return tx.Commit()
}

func (p *Postgres) GetNetworkByUID(ctx context.Context, uid uint64) (Network, error) {
	n, err := scanNetwork(p.db.QueryRowContext(ctx,
		`SELECT `+networkColumns+` FROM overlink_networks WHERE uid = $1`, uid))
	if errors.Is(err, sql.ErrNoRows) {
		return Network{}, ErrNotFound
	}
	if err != nil {
		return Network{}, err
	}
	return n, nil
}

func (p *Postgres) GetNetworkByTeamAndID(ctx context.Context, teamID uint64, id string) (Network, error) {
	n, err := scanNetwork(p.db.QueryRowContext(ctx,
		`SELECT `+networkColumns+` FROM overlink_networks WHERE team_id = $1 AND id = $2`, teamID, id))
	if errors.Is(err, sql.ErrNoRows) {
		return Network{}, ErrNotFound
	}
	if err != nil {
		return Network{}, err
	}
	return n, nil
}

func (p *Postgres) ListNetworksByTeam(ctx context.Context, teamID uint64) ([]Network, error) {
	rows, err := p.db.QueryContext(ctx,
		`SELECT `+networkColumns+` FROM overlink_networks WHERE team_id = $1 ORDER BY uid`, teamID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanNetworks(rows)
}

func (p *Postgres) ListNetworks(ctx context.Context) ([]Network, error) {
	rows, err := p.db.QueryContext(ctx,
		`SELECT `+networkColumns+` FROM overlink_networks ORDER BY uid`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanNetworks(rows)
}

func scanNetworks(rows *sql.Rows) ([]Network, error) {
	var out []Network
	for rows.Next() {
		n, err := scanNetwork(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

func (p *Postgres) DeleteNetwork(ctx context.Context, uid uint64) error {
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	res, err := tx.ExecContext(ctx, `DELETE FROM overlink_networks WHERE uid = $1`, uid)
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
	if _, err := tx.ExecContext(ctx, `UPDATE overlink_meta SET revision = revision + 1`); err != nil {
		return fmt.Errorf("bump revision: %w", err)
	}
	return tx.Commit()
}

func (p *Postgres) UpdateNetworkConfig(ctx context.Context, networkUID uint64, cfg NodeConfig) (uint64, error) {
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
		WHERE uid = $1 RETURNING config_revision`, networkUID, cfgJSON).Scan(&rev)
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

// —— 节点 / 路由 ——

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
			(peer_id, network_uid, addrs, relay_addrs, reachable_subnets, vnets, version, last_seen,
			 applied_config_revision, restart_pending)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
		ON CONFLICT (peer_id) DO UPDATE SET
			network_uid = EXCLUDED.network_uid,
			addrs = EXCLUDED.addrs,
			relay_addrs = EXCLUDED.relay_addrs,
			reachable_subnets = EXCLUDED.reachable_subnets,
			vnets = EXCLUDED.vnets,
			version = EXCLUDED.version,
			last_seen = EXCLUDED.last_seen,
			applied_config_revision = EXCLUDED.applied_config_revision,
			restart_pending = EXCLUDED.restart_pending`,
		n.PeerID, n.NetworkUID, addrs, relayAddrs, subnets, vnets, n.Version, n.LastSeen,
		n.AppliedConfigRevision, n.RestartPending)
	if err != nil {
		return 0, fmt.Errorf("upsert node: %w", err)
	}

	if _, err := tx.ExecContext(ctx, `DELETE FROM overlink_routes WHERE peer_id = $1`, n.PeerID); err != nil {
		return 0, fmt.Errorf("clear routes: %w", err)
	}
	for _, v := range n.Vnets {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO overlink_routes (vnet_cidr, real_subnet, peer_id, network_uid) VALUES ($1, $2, $3, $4)`,
			v.Cidr, v.RealSubnet, n.PeerID, n.NetworkUID); err != nil {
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
		SELECT peer_id, network_uid, addrs, relay_addrs, reachable_subnets, vnets, version, last_seen,
		       applied_config_revision, restart_pending
		FROM overlink_nodes WHERE peer_id = $1`, peerID)

	var (
		n                                 Node
		addrs, relayAddrs, subnets, vnets []byte
	)
	err := row.Scan(&n.PeerID, &n.NetworkUID, &addrs, &relayAddrs, &subnets, &vnets, &n.Version, &n.LastSeen,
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
		SELECT peer_id, network_uid, addrs, relay_addrs, reachable_subnets, vnets, version, last_seen,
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
		if err := rows.Scan(&n.PeerID, &n.NetworkUID, &addrs, &relayAddrs, &subnets, &vnets, &n.Version, &n.LastSeen,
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
		`SELECT vnet_cidr, real_subnet, peer_id, network_uid FROM overlink_routes ORDER BY vnet_cidr`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []Route
	for rows.Next() {
		var r Route
		if err := rows.Scan(&r.VnetCIDR, &r.Subnet, &r.PeerID, &r.NetworkUID); err != nil {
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

// —— 中继 ——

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

// —— ACL ——

func (p *Postgres) PutACL(ctx context.Context, rule acl.Rule) (acl.Rule, uint64, error) {
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return acl.Rule{}, 0, err
	}
	defer tx.Rollback()

	if rule.ID == 0 {
		err = tx.QueryRowContext(ctx, `
			INSERT INTO overlink_acl (network_uid, source_vnet, dest_vnet, protocol, ports)
			VALUES ($1, $2, $3, $4, $5) RETURNING id`,
			rule.NetworkUID, rule.SourceVNet, rule.DestVNet, rule.Protocol, rule.Ports).Scan(&rule.ID)
		if err != nil {
			return acl.Rule{}, 0, fmt.Errorf("insert acl: %w", err)
		}
	} else {
		res, err := tx.ExecContext(ctx, `
			UPDATE overlink_acl SET network_uid = $6, source_vnet = $2, dest_vnet = $3, protocol = $4, ports = $5 WHERE id = $1`,
			rule.ID, rule.SourceVNet, rule.DestVNet, rule.Protocol, rule.Ports, rule.NetworkUID)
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
		`SELECT id, network_uid, source_vnet, dest_vnet, protocol, ports FROM overlink_acl ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []acl.Rule
	for rows.Next() {
		var r acl.Rule
		if err := rows.Scan(&r.ID, &r.NetworkUID, &r.SourceVNet, &r.DestVNet, &r.Protocol, &r.Ports); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// —— 准入：enroll token 与 known_peers ——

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
		INSERT INTO overlink_tokens (id, token_hash, network_uid, created_by, expires_at, uses_left, used_by, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		ON CONFLICT DO NOTHING`,
		t.ID, tokenHash, t.NetworkUID, nullUint64(t.CreatedBy), t.ExpiresAt, t.UsesLeft, usedByJSON, t.CreatedAt)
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

func (p *Postgres) CreateTokenCapped(ctx context.Context, teamID uint64, t Token, tokenHash []byte, max int) error {
	usedBy := t.UsedBy
	if usedBy == nil {
		usedBy = []string{}
	}
	usedByJSON, err := json.Marshal(usedBy)
	if err != nil {
		return err
	}
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var got uint64
	err = tx.QueryRowContext(ctx,
		`SELECT id FROM overlink_teams WHERE id = $1 FOR UPDATE`, teamID).Scan(&got)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	var exists bool
	if err := tx.QueryRowContext(ctx,
		`SELECT EXISTS (SELECT 1 FROM overlink_networks WHERE uid = $1 AND team_id = $2)`,
		t.NetworkUID, teamID).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		return ErrNotFound
	}
	var count int
	if err := tx.QueryRowContext(ctx, `
		SELECT count(*) FROM overlink_tokens t
		JOIN overlink_networks n ON n.uid = t.network_uid
		WHERE n.team_id = $1`, teamID).Scan(&count); err != nil {
		return err
	}
	if max > 0 && count >= max {
		return ErrLimit
	}
	res, err := tx.ExecContext(ctx, `
		INSERT INTO overlink_tokens (id, token_hash, network_uid, created_by, expires_at, uses_left, used_by, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		ON CONFLICT DO NOTHING`,
		t.ID, tokenHash, t.NetworkUID, nullUint64(t.CreatedBy), t.ExpiresAt, t.UsesLeft, usedByJSON, t.CreatedAt)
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
	return tx.Commit()
}

func (p *Postgres) ListTokens(ctx context.Context) ([]Token, error) {
	rows, err := p.db.QueryContext(ctx, `
		SELECT id, network_uid, created_by, expires_at, uses_left, used_by, created_at
		FROM overlink_tokens ORDER BY created_at, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []Token
	for rows.Next() {
		var (
			t         Token
			createdBy sql.NullInt64
			usedBy    []byte
		)
		if err := rows.Scan(&t.ID, &t.NetworkUID, &createdBy, &t.ExpiresAt, &t.UsesLeft, &usedBy, &t.CreatedAt); err != nil {
			return nil, err
		}
		t.CreatedBy = uint64OrZero(createdBy)
		if err := json.Unmarshal(usedBy, &t.UsedBy); err != nil {
			return nil, fmt.Errorf("decode used_by: %w", err)
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (p *Postgres) ConsumeToken(ctx context.Context, tokenHash []byte, peerID string, now time.Time) (Token, error) {
	var (
		t         Token
		createdBy sql.NullInt64
		usedBy    []byte
	)
	err := p.db.QueryRowContext(ctx, `
		UPDATE overlink_tokens
		SET uses_left = uses_left - 1, used_by = used_by || to_jsonb($2::text)
		WHERE token_hash = $1 AND uses_left > 0 AND expires_at > $3
		RETURNING id, network_uid, created_by, expires_at, uses_left, used_by, created_at`,
		tokenHash, peerID, now).
		Scan(&t.ID, &t.NetworkUID, &createdBy, &t.ExpiresAt, &t.UsesLeft, &usedBy, &t.CreatedAt)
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
	t.CreatedBy = uint64OrZero(createdBy)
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
		INSERT INTO overlink_known_peers (peer_id, network_uid, first_enrolled_at)
		VALUES ($1, $2, $3)
		ON CONFLICT (peer_id) DO UPDATE SET network_uid = EXCLUDED.network_uid`,
		k.PeerID, k.NetworkUID, k.FirstEnrolledAt)
	if err != nil {
		return fmt.Errorf("put known peer: %w", err)
	}
	return nil
}

func (p *Postgres) GetKnownPeer(ctx context.Context, peerID string) (KnownPeer, error) {
	var k KnownPeer
	err := p.db.QueryRowContext(ctx, `
		SELECT peer_id, network_uid, first_enrolled_at FROM overlink_known_peers WHERE peer_id = $1`, peerID).
		Scan(&k.PeerID, &k.NetworkUID, &k.FirstEnrolledAt)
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
		SELECT peer_id, network_uid, first_enrolled_at FROM overlink_known_peers ORDER BY peer_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []KnownPeer
	for rows.Next() {
		var k KnownPeer
		if err := rows.Scan(&k.PeerID, &k.NetworkUID, &k.FirstEnrolledAt); err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

// —— 节点配置 ——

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

func (p *Postgres) PutNodeConfig(ctx context.Context, peerID string, networkUID uint64, override NodeConfigOverride) (uint64, error) {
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
		INSERT INTO overlink_node_config (peer_id, network_uid, config, config_revision)
		VALUES ($1, $2, $3, 1)
		ON CONFLICT (peer_id) DO UPDATE SET
			network_uid = EXCLUDED.network_uid,
			config = EXCLUDED.config,
			config_revision = overlink_node_config.config_revision + 1
		RETURNING config_revision`, peerID, networkUID, cfgJSON).Scan(&rev)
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

// —— 中继配置（平台级）——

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

// —— 用户 ——

const userColumns = `id, username, COALESCE(email, ''), display_name, password_hash,
	email_verified, must_change_password, totp_enabled, totp_secret, disabled,
	created_at, updated_at, last_login_at`

func scanUser(row scanner) (User, error) {
	var (
		u         User
		lastLogin sql.NullTime
	)
	if err := row.Scan(&u.ID, &u.Username, &u.Email, &u.DisplayName, &u.PasswordHash,
		&u.EmailVerified, &u.MustChangePassword, &u.TOTPEnabled, &u.TOTPSecret, &u.Disabled,
		&u.CreatedAt, &u.UpdatedAt, &lastLogin); err != nil {
		return User{}, err
	}
	if lastLogin.Valid {
		u.LastLoginAt = lastLogin.Time
	}
	return u, nil
}

func (p *Postgres) CreateUser(ctx context.Context, u User) (uint64, error) {
	if u.Username == "" {
		return 0, ErrInvalidArgument
	}
	email := normalizeEmail(u.Email)
	var emailVal any
	if email != "" {
		emailVal = email
	}
	if u.CreatedAt.IsZero() {
		u.CreatedAt = time.Now()
	}
	if u.UpdatedAt.IsZero() {
		u.UpdatedAt = u.CreatedAt
	}
	var id uint64
	err := p.db.QueryRowContext(ctx, `
		INSERT INTO overlink_users
			(username, email, display_name, password_hash, email_verified, must_change_password,
			 totp_enabled, totp_secret, disabled, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
		ON CONFLICT DO NOTHING
		RETURNING id`,
		u.Username, emailVal, u.DisplayName, u.PasswordHash, u.EmailVerified, u.MustChangePassword,
		u.TOTPEnabled, u.TOTPSecret, u.Disabled, u.CreatedAt, u.UpdatedAt).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrExists
	}
	if err != nil {
		return 0, fmt.Errorf("create user: %w", err)
	}
	return id, nil
}

// insertUserTx 在事务内插入用户；用户名/邮箱冲突返回 ErrExists。
func insertUserTx(ctx context.Context, tx *sql.Tx, u User) (uint64, error) {
	if u.Username == "" {
		return 0, ErrInvalidArgument
	}
	email := normalizeEmail(u.Email)
	var emailVal any
	if email != "" {
		emailVal = email
	}
	if u.CreatedAt.IsZero() {
		u.CreatedAt = time.Now()
	}
	if u.UpdatedAt.IsZero() {
		u.UpdatedAt = u.CreatedAt
	}
	var id uint64
	err := tx.QueryRowContext(ctx, `
		INSERT INTO overlink_users
			(username, email, display_name, password_hash, email_verified, must_change_password,
			 totp_enabled, totp_secret, disabled, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
		ON CONFLICT DO NOTHING
		RETURNING id`,
		u.Username, emailVal, u.DisplayName, u.PasswordHash, u.EmailVerified, u.MustChangePassword,
		u.TOTPEnabled, u.TOTPSecret, u.Disabled, u.CreatedAt, u.UpdatedAt).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrExists
	}
	if err != nil {
		return 0, fmt.Errorf("create user: %w", err)
	}
	return id, nil
}

func validateNewTeam(team *Team) error {
	if team.Slug == "" {
		return ErrInvalidArgument
	}
	if team.Kind == "" {
		team.Kind = TeamOrg
	}
	if team.Kind != TeamPersonal && team.Kind != TeamOrg {
		return ErrInvalidArgument
	}
	if team.CreatedAt.IsZero() {
		team.CreatedAt = time.Now()
	}
	return nil
}

func (p *Postgres) CreateUserWithTeamOwner(ctx context.Context, u User, team Team) (uint64, uint64, error) {
	if err := validateNewTeam(&team); err != nil {
		return 0, 0, err
	}
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, 0, err
	}
	defer tx.Rollback()

	userID, err := insertUserTx(ctx, tx, u)
	if err != nil {
		return 0, 0, err
	}
	if team.CreatedBy == 0 {
		team.CreatedBy = userID
	}
	var teamID uint64
	err = tx.QueryRowContext(ctx, `
		INSERT INTO overlink_teams (slug, name, kind, created_by, created_at)
		VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (slug) DO NOTHING
		RETURNING id`,
		team.Slug, team.Name, team.Kind, nullUint64(team.CreatedBy), team.CreatedAt).Scan(&teamID)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, 0, ErrExists
	}
	if err != nil {
		return 0, 0, fmt.Errorf("create team: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO overlink_team_members (team_id, user_id, role, joined_at)
		VALUES ($1, $2, 'owner', $3)`, teamID, userID, team.CreatedAt); err != nil {
		return 0, 0, fmt.Errorf("create team owner: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return 0, 0, err
	}
	return userID, teamID, nil
}

func (p *Postgres) CreateUserAsTeamOwner(ctx context.Context, u User, teamID uint64) (uint64, error) {
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()

	var got uint64
	err = tx.QueryRowContext(ctx,
		`SELECT id FROM overlink_teams WHERE id = $1 FOR UPDATE`, teamID).Scan(&got)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrNotFound
	}
	if err != nil {
		return 0, err
	}
	var hasOwner bool
	if err := tx.QueryRowContext(ctx,
		`SELECT EXISTS (SELECT 1 FROM overlink_team_members WHERE team_id = $1 AND role = 'owner')`,
		teamID).Scan(&hasOwner); err != nil {
		return 0, err
	}
	if hasOwner {
		return 0, ErrOwnerImmutable
	}
	userID, err := insertUserTx(ctx, tx, u)
	if err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO overlink_team_members (team_id, user_id, role, joined_at)
		VALUES ($1, $2, 'owner', now())`, teamID, userID); err != nil {
		return 0, fmt.Errorf("create team owner: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return userID, nil
}

func (p *Postgres) CreateUserWithTeamMember(ctx context.Context, u User, teamID uint64, role TeamRole) (uint64, error) {
	if !memberRoleValid(role) {
		if role == RoleOwner {
			return 0, ErrOwnerImmutable
		}
		return 0, ErrInvalidArgument
	}
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()

	var got uint64
	err = tx.QueryRowContext(ctx,
		`SELECT id FROM overlink_teams WHERE id = $1 FOR UPDATE`, teamID).Scan(&got)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrNotFound
	}
	if err != nil {
		return 0, err
	}
	userID, err := insertUserTx(ctx, tx, u)
	if err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO overlink_team_members (team_id, user_id, role, joined_at)
		VALUES ($1, $2, $3, now())`, teamID, userID, role); err != nil {
		return 0, fmt.Errorf("create team member: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return userID, nil
}

func (p *Postgres) GetUserByID(ctx context.Context, id uint64) (User, error) {
	u, err := scanUser(p.db.QueryRowContext(ctx,
		`SELECT `+userColumns+` FROM overlink_users WHERE id = $1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, ErrNotFound
	}
	if err != nil {
		return User{}, err
	}
	return u, nil
}

func (p *Postgres) GetUserByUsernameOrEmail(ctx context.Context, login string) (User, error) {
	u, err := scanUser(p.db.QueryRowContext(ctx, `
		SELECT `+userColumns+` FROM overlink_users
		WHERE username = $1 OR (email IS NOT NULL AND lower(email) = lower($1))
		ORDER BY (username = $1) DESC, id
		LIMIT 1`, login))
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, ErrNotFound
	}
	if err != nil {
		return User{}, err
	}
	return u, nil
}

func (p *Postgres) updateUser(ctx context.Context, id uint64, set string, args ...any) error {
	query := `UPDATE overlink_users SET ` + set + `, updated_at = now() WHERE id = $1`
	args = append([]any{id}, args...)
	res, err := p.db.ExecContext(ctx, query, args...)
	if err != nil {
		return fmt.Errorf("update user: %w", err)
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

func (p *Postgres) SetUserPasswordHash(ctx context.Context, id uint64, hash string) error {
	return p.updateUser(ctx, id, `password_hash = $2`, hash)
}

func (p *Postgres) SetUserEmailVerified(ctx context.Context, id uint64, verified bool) error {
	return p.updateUser(ctx, id, `email_verified = $2`, verified)
}

func (p *Postgres) SetUserDisabled(ctx context.Context, id uint64, disabled bool) error {
	return p.updateUser(ctx, id, `disabled = $2`, disabled)
}

// DisableUserIfNotOwner 在事务内先锁用户行（FOR UPDATE），再校验其是否仍为
// 任一团队 owner。TransferTeamOwner 同样在事务内锁目标用户行，二者串行化：
//   - 禁用先提交 → 移交读到 disabled 并返回 ErrUserDisabled；
//   - 移交先提交 → 禁用看到 owner membership 并返回 ErrOwnerImmutable。
func (p *Postgres) DisableUserIfNotOwner(ctx context.Context, id uint64) error {
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var disabled bool
	err = tx.QueryRowContext(ctx,
		`SELECT disabled FROM overlink_users WHERE id = $1 FOR UPDATE`, id).Scan(&disabled)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	var isOwner bool
	if err := tx.QueryRowContext(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM overlink_team_members WHERE user_id = $1 AND role = 'owner'
		)`, id).Scan(&isOwner); err != nil {
		return err
	}
	if isOwner {
		return ErrOwnerImmutable
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE overlink_users SET disabled = TRUE, updated_at = now() WHERE id = $1`, id); err != nil {
		return fmt.Errorf("disable user: %w", err)
	}
	return tx.Commit()
}

func (p *Postgres) SetUserMustChangePassword(ctx context.Context, id uint64, must bool) error {
	return p.updateUser(ctx, id, `must_change_password = $2`, must)
}

func (p *Postgres) SetUserTOTP(ctx context.Context, id uint64, enabled bool, secret string) error {
	return p.updateUser(ctx, id, `totp_enabled = $2, totp_secret = $3`, enabled, secret)
}

func (p *Postgres) ListUsers(ctx context.Context) ([]User, error) {
	rows, err := p.db.QueryContext(ctx, `SELECT `+userColumns+` FROM overlink_users ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

func (p *Postgres) TouchUserLogin(ctx context.Context, id uint64, at time.Time) error {
	res, err := p.db.ExecContext(ctx,
		`UPDATE overlink_users SET last_login_at = $2 WHERE id = $1`, id, at)
	if err != nil {
		return fmt.Errorf("touch user login: %w", err)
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

// —— 用户令牌 ——

func (p *Postgres) CreateUserToken(ctx context.Context, t UserToken, tokenHash []byte) error {
	if t.UserID == 0 || !t.Kind.valid() || t.ExpiresAt.IsZero() {
		return ErrInvalidArgument
	}
	if t.CreatedAt.IsZero() {
		t.CreatedAt = time.Now()
	}
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var exists bool
	if err := tx.QueryRowContext(ctx,
		`SELECT EXISTS (SELECT 1 FROM overlink_users WHERE id = $1)`, t.UserID).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		return ErrNotFound
	}
	// 同 kind 旧令牌全部失效（resend/重新申请语义）
	if _, err := tx.ExecContext(ctx,
		`DELETE FROM overlink_user_tokens WHERE user_id = $1 AND kind = $2`, t.UserID, t.Kind); err != nil {
		return fmt.Errorf("invalidate user tokens: %w", err)
	}
	var id uint64
	err = tx.QueryRowContext(ctx, `
		INSERT INTO overlink_user_tokens (user_id, kind, token_hash, expires_at, created_at)
		VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT DO NOTHING
		RETURNING id`,
		t.UserID, t.Kind, tokenHash, t.ExpiresAt, t.CreatedAt).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrExists
	}
	if err != nil {
		return fmt.Errorf("create user token: %w", err)
	}
	return tx.Commit()
}

func (p *Postgres) ConsumeUserToken(ctx context.Context, kind UserTokenKind, tokenHash []byte, now time.Time) (uint64, error) {
	var userID uint64
	err := p.db.QueryRowContext(ctx, `
		UPDATE overlink_user_tokens SET used_at = $3
		WHERE token_hash = $1 AND kind = $2 AND used_at IS NULL AND expires_at > $3
		RETURNING user_id`, tokenHash, kind, now).Scan(&userID)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrNotFound
	}
	if err != nil {
		return 0, fmt.Errorf("consume user token: %w", err)
	}
	return userID, nil
}

func (p *Postgres) DeleteUserTokens(ctx context.Context, userID uint64, kind UserTokenKind) error {
	if _, err := p.db.ExecContext(ctx,
		`DELETE FROM overlink_user_tokens WHERE user_id = $1 AND kind = $2`, userID, kind); err != nil {
		return fmt.Errorf("delete user tokens: %w", err)
	}
	return nil
}

// —— 团队 ——

func scanTeam(row scanner) (Team, error) {
	var (
		t         Team
		createdBy sql.NullInt64
	)
	if err := row.Scan(&t.ID, &t.Slug, &t.Name, &t.Kind, &createdBy, &t.CreatedAt); err != nil {
		return Team{}, err
	}
	t.CreatedBy = uint64OrZero(createdBy)
	return t, nil
}

func (p *Postgres) CreateTeamWithOwner(ctx context.Context, team Team, ownerID uint64) (uint64, error) {
	if team.Slug == "" || ownerID == 0 {
		return 0, ErrInvalidArgument
	}
	if team.Kind == "" {
		team.Kind = TeamOrg
	}
	if team.Kind != TeamPersonal && team.Kind != TeamOrg {
		return 0, ErrInvalidArgument
	}
	if team.CreatedAt.IsZero() {
		team.CreatedAt = time.Now()
	}
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()

	var disabled bool
	err = tx.QueryRowContext(ctx,
		`SELECT disabled FROM overlink_users WHERE id = $1`, ownerID).Scan(&disabled)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrNotFound
	}
	if err != nil {
		return 0, err
	}
	if disabled {
		return 0, ErrUserDisabled
	}

	var id uint64
	err = tx.QueryRowContext(ctx, `
		INSERT INTO overlink_teams (slug, name, kind, created_by, created_at)
		VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (slug) DO NOTHING
		RETURNING id`,
		team.Slug, team.Name, team.Kind, nullUint64(team.CreatedBy), team.CreatedAt).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrExists
	}
	if err != nil {
		return 0, fmt.Errorf("create team: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO overlink_team_members (team_id, user_id, role, joined_at)
		VALUES ($1, $2, 'owner', $3)`, id, ownerID, team.CreatedAt); err != nil {
		return 0, fmt.Errorf("create team owner: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return id, nil
}

func (p *Postgres) CreateTeamWithOwnerCapped(ctx context.Context, team Team, ownerID uint64, maxTeamsPerUser int) (uint64, error) {
	if err := validateNewTeam(&team); err != nil {
		return 0, err
	}
	if ownerID == 0 {
		return 0, ErrInvalidArgument
	}
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()

	var disabled bool
	err = tx.QueryRowContext(ctx,
		`SELECT disabled FROM overlink_users WHERE id = $1 FOR UPDATE`, ownerID).Scan(&disabled)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrNotFound
	}
	if err != nil {
		return 0, err
	}
	if disabled {
		return 0, ErrUserDisabled
	}
	if maxTeamsPerUser > 0 {
		var count int
		if err := tx.QueryRowContext(ctx,
			`SELECT count(*) FROM overlink_team_members WHERE user_id = $1`, ownerID).Scan(&count); err != nil {
			return 0, err
		}
		if count >= maxTeamsPerUser {
			return 0, ErrLimit
		}
	}
	if team.CreatedBy == 0 {
		team.CreatedBy = ownerID
	}
	var id uint64
	err = tx.QueryRowContext(ctx, `
		INSERT INTO overlink_teams (slug, name, kind, created_by, created_at)
		VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (slug) DO NOTHING
		RETURNING id`,
		team.Slug, team.Name, team.Kind, nullUint64(team.CreatedBy), team.CreatedAt).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrExists
	}
	if err != nil {
		return 0, fmt.Errorf("create team: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO overlink_team_members (team_id, user_id, role, joined_at)
		VALUES ($1, $2, 'owner', $3)`, id, ownerID, team.CreatedAt); err != nil {
		return 0, fmt.Errorf("create team owner: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return id, nil
}

func (p *Postgres) GetTeam(ctx context.Context, id uint64) (Team, error) {
	t, err := scanTeam(p.db.QueryRowContext(ctx,
		`SELECT id, slug, name, kind, created_by, created_at FROM overlink_teams WHERE id = $1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return Team{}, ErrNotFound
	}
	if err != nil {
		return Team{}, err
	}
	return t, nil
}

func (p *Postgres) ListTeamsForUser(ctx context.Context, userID uint64) ([]Team, error) {
	rows, err := p.db.QueryContext(ctx, `
		SELECT t.id, t.slug, t.name, t.kind, t.created_by, t.created_at
		FROM overlink_teams t
		JOIN overlink_team_members m ON m.team_id = t.id
		WHERE m.user_id = $1
		ORDER BY t.id`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []Team
	for rows.Next() {
		t, err := scanTeam(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (p *Postgres) UpdateTeam(ctx context.Context, id uint64, name string) error {
	res, err := p.db.ExecContext(ctx, `UPDATE overlink_teams SET name = $2 WHERE id = $1`, id, name)
	if err != nil {
		return fmt.Errorf("update team: %w", err)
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

func (p *Postgres) DeleteTeam(ctx context.Context, id uint64) error {
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var got uint64
	err = tx.QueryRowContext(ctx,
		`SELECT id FROM overlink_teams WHERE id = $1 FOR UPDATE`, id).Scan(&got)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	var networks int
	if err := tx.QueryRowContext(ctx,
		`SELECT count(*) FROM overlink_networks WHERE team_id = $1`, id).Scan(&networks); err != nil {
		return err
	}
	if networks > 0 {
		return ErrNotEmpty
	}
	var pendingInvites int
	if err := tx.QueryRowContext(ctx,
		`SELECT count(*) FROM overlink_team_invites WHERE team_id = $1 AND uses_left > 0`, id).Scan(&pendingInvites); err != nil {
		return err
	}
	if pendingInvites > 0 {
		return ErrNotEmpty
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM overlink_teams WHERE id = $1`, id); err != nil {
		return fmt.Errorf("delete team: %w", err)
	}
	return tx.Commit()
}

func (p *Postgres) CreateTeamInvite(ctx context.Context, inv TeamInvite, tokenHash []byte) (uint64, error) {
	if inv.TeamID == 0 || !memberRoleValid(inv.Role) || inv.ExpiresAt.IsZero() {
		return 0, ErrInvalidArgument
	}
	if inv.CreatedAt.IsZero() {
		inv.CreatedAt = time.Now()
	}
	var id uint64
	err := p.db.QueryRowContext(ctx, `
		INSERT INTO overlink_team_invites (team_id, token_hash, role, uses_left, expires_at, created_by, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		ON CONFLICT (token_hash) DO NOTHING
		RETURNING id`,
		inv.TeamID, tokenHash, inv.Role, inv.UsesLeft, inv.ExpiresAt, nullUint64(inv.CreatedBy), inv.CreatedAt).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrExists
	}
	if err != nil {
		return 0, fmt.Errorf("create team invite: %w", err)
	}
	return id, nil
}

func (p *Postgres) CountTeamInvites(ctx context.Context, teamID uint64) (int, error) {
	var exists bool
	if err := p.db.QueryRowContext(ctx,
		`SELECT EXISTS (SELECT 1 FROM overlink_teams WHERE id = $1)`, teamID).Scan(&exists); err != nil {
		return 0, err
	}
	if !exists {
		return 0, ErrNotFound
	}
	var n int
	if err := p.db.QueryRowContext(ctx,
		`SELECT count(*) FROM overlink_team_invites WHERE team_id = $1 AND uses_left > 0`, teamID).Scan(&n); err != nil {
		return 0, err
	}
	return n, nil
}

func (p *Postgres) ListTeamMembers(ctx context.Context, teamID uint64) ([]TeamMember, error) {
	var exists bool
	if err := p.db.QueryRowContext(ctx,
		`SELECT EXISTS (SELECT 1 FROM overlink_teams WHERE id = $1)`, teamID).Scan(&exists); err != nil {
		return nil, err
	}
	if !exists {
		return nil, ErrNotFound
	}
	rows, err := p.db.QueryContext(ctx, `
		SELECT team_id, user_id, role, joined_at FROM overlink_team_members
		WHERE team_id = $1 ORDER BY user_id`, teamID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []TeamMember
	for rows.Next() {
		var m TeamMember
		if err := rows.Scan(&m.TeamID, &m.UserID, &m.Role, &m.JoinedAt); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

func (p *Postgres) GetTeamMember(ctx context.Context, teamID, userID uint64) (TeamMember, error) {
	var m TeamMember
	err := p.db.QueryRowContext(ctx, `
		SELECT team_id, user_id, role, joined_at FROM overlink_team_members
		WHERE team_id = $1 AND user_id = $2`, teamID, userID).
		Scan(&m.TeamID, &m.UserID, &m.Role, &m.JoinedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return TeamMember{}, ErrNotFound
	}
	if err != nil {
		return TeamMember{}, err
	}
	return m, nil
}

func (p *Postgres) AddTeamMember(ctx context.Context, teamID, userID uint64, role TeamRole) error {
	if !memberRoleValid(role) {
		if role == RoleOwner {
			return ErrOwnerImmutable
		}
		return ErrInvalidArgument
	}
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var got uint64
	err = tx.QueryRowContext(ctx,
		`SELECT id FROM overlink_teams WHERE id = $1 FOR UPDATE`, teamID).Scan(&got)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	var exists bool
	if err := tx.QueryRowContext(ctx,
		`SELECT EXISTS (SELECT 1 FROM overlink_users WHERE id = $1)`, userID).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		return ErrNotFound
	}
	res, err := tx.ExecContext(ctx, `
		INSERT INTO overlink_team_members (team_id, user_id, role, joined_at)
		VALUES ($1, $2, $3, now())
		ON CONFLICT (team_id, user_id) DO NOTHING`, teamID, userID, role)
	if err != nil {
		return fmt.Errorf("add team member: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrExists
	}
	return tx.Commit()
}

func (p *Postgres) AddTeamMemberCapped(ctx context.Context, teamID, userID uint64, role TeamRole, maxMembers int) error {
	if !memberRoleValid(role) {
		if role == RoleOwner {
			return ErrOwnerImmutable
		}
		return ErrInvalidArgument
	}
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var got uint64
	err = tx.QueryRowContext(ctx,
		`SELECT id FROM overlink_teams WHERE id = $1 FOR UPDATE`, teamID).Scan(&got)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	var exists bool
	if err := tx.QueryRowContext(ctx,
		`SELECT EXISTS (SELECT 1 FROM overlink_users WHERE id = $1)`, userID).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		return ErrNotFound
	}
	if maxMembers > 0 {
		var count int
		if err := tx.QueryRowContext(ctx,
			`SELECT count(*) FROM overlink_team_members WHERE team_id = $1`, teamID).Scan(&count); err != nil {
			return err
		}
		if count >= maxMembers {
			return ErrLimit
		}
	}
	res, err := tx.ExecContext(ctx, `
		INSERT INTO overlink_team_members (team_id, user_id, role, joined_at)
		VALUES ($1, $2, $3, now())
		ON CONFLICT (team_id, user_id) DO NOTHING`, teamID, userID, role)
	if err != nil {
		return fmt.Errorf("add team member: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrExists
	}
	return tx.Commit()
}

func (p *Postgres) SetTeamMemberRole(ctx context.Context, teamID, userID uint64, role TeamRole) error {
	if !memberRoleValid(role) {
		if role == RoleOwner {
			return ErrOwnerImmutable
		}
		return ErrInvalidArgument
	}
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var got uint64
	err = tx.QueryRowContext(ctx,
		`SELECT id FROM overlink_teams WHERE id = $1 FOR UPDATE`, teamID).Scan(&got)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	var cur TeamRole
	err = tx.QueryRowContext(ctx, `
		SELECT role FROM overlink_team_members WHERE team_id = $1 AND user_id = $2`,
		teamID, userID).Scan(&cur)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if cur == RoleOwner {
		return ErrOwnerImmutable
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE overlink_team_members SET role = $3 WHERE team_id = $1 AND user_id = $2`,
		teamID, userID, role); err != nil {
		return fmt.Errorf("set team member role: %w", err)
	}
	return tx.Commit()
}

func (p *Postgres) RemoveTeamMember(ctx context.Context, teamID, userID uint64) error {
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var got uint64
	err = tx.QueryRowContext(ctx,
		`SELECT id FROM overlink_teams WHERE id = $1 FOR UPDATE`, teamID).Scan(&got)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	var cur TeamRole
	err = tx.QueryRowContext(ctx, `
		SELECT role FROM overlink_team_members WHERE team_id = $1 AND user_id = $2`,
		teamID, userID).Scan(&cur)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if cur == RoleOwner {
		return ErrOwnerImmutable
	}
	if _, err := tx.ExecContext(ctx, `
		DELETE FROM overlink_team_members WHERE team_id = $1 AND user_id = $2`,
		teamID, userID); err != nil {
		return fmt.Errorf("remove team member: %w", err)
	}
	return tx.Commit()
}

func (p *Postgres) TransferTeamOwner(ctx context.Context, teamID, newOwnerID uint64) error {
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	// 团队行锁：串行化 owner 变更/成员变更，配合部分唯一索引保证不变量。
	var got uint64
	err = tx.QueryRowContext(ctx,
		`SELECT id FROM overlink_teams WHERE id = $1 FOR UPDATE`, teamID).Scan(&got)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}

	// 目标必须是团队成员（团队行锁已固定成员关系）。
	var memberRole TeamRole
	err = tx.QueryRowContext(ctx, `
		SELECT role FROM overlink_team_members WHERE team_id = $1 AND user_id = $2`,
		teamID, newOwnerID).Scan(&memberRole)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	// 锁目标用户行后再读 disabled：与 DisableUserIfNotOwner 串行化，
	// 防止"刚确认未禁用，随后被并发禁用并升为 owner"。
	var disabled bool
	err = tx.QueryRowContext(ctx,
		`SELECT disabled FROM overlink_users WHERE id = $1 FOR UPDATE`, newOwnerID).Scan(&disabled)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if disabled {
		return ErrUserDisabled
	}

	var cur uint64
	err = tx.QueryRowContext(ctx, `
		SELECT user_id FROM overlink_team_members WHERE team_id = $1 AND role = 'owner' FOR UPDATE`,
		teamID).Scan(&cur)
	hasOwner := err == nil
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	// 先降旧 owner（顺序颠倒会撞部分唯一索引），再升目标。
	if hasOwner && cur != newOwnerID {
		if _, err := tx.ExecContext(ctx, `
			UPDATE overlink_team_members SET role = 'admin'
			WHERE team_id = $1 AND user_id = $2`, teamID, cur); err != nil {
			return fmt.Errorf("demote owner: %w", err)
		}
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE overlink_team_members SET role = 'owner'
		WHERE team_id = $1 AND user_id = $2`, teamID, newOwnerID); err != nil {
		return fmt.Errorf("promote owner: %w", err)
	}
	return tx.Commit()
}

func (p *Postgres) CountUserTeams(ctx context.Context, userID uint64) (int, error) {
	var n int
	if err := p.db.QueryRowContext(ctx,
		`SELECT count(*) FROM overlink_team_members WHERE user_id = $1`, userID).Scan(&n); err != nil {
		return 0, err
	}
	return n, nil
}

func (p *Postgres) CountTeamMembers(ctx context.Context, teamID uint64) (int, error) {
	var n int
	if err := p.db.QueryRowContext(ctx,
		`SELECT count(*) FROM overlink_team_members WHERE team_id = $1`, teamID).Scan(&n); err != nil {
		return 0, err
	}
	return n, nil
}

func (p *Postgres) ListTeams(ctx context.Context) ([]Team, error) {
	rows, err := p.db.QueryContext(ctx,
		`SELECT id, slug, name, kind, created_by, created_at FROM overlink_teams ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []Team
	for rows.Next() {
		t, err := scanTeam(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (p *Postgres) ListTeamOwners(ctx context.Context) ([]TeamMember, error) {
	rows, err := p.db.QueryContext(ctx, `
		SELECT team_id, user_id, role, joined_at FROM overlink_team_members
		WHERE role = 'owner' ORDER BY team_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []TeamMember
	for rows.Next() {
		var m TeamMember
		if err := rows.Scan(&m.TeamID, &m.UserID, &m.Role, &m.JoinedAt); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

func (p *Postgres) DeleteTokensCreatedBy(ctx context.Context, teamID, userID uint64) (int, error) {
	res, err := p.db.ExecContext(ctx, `
		DELETE FROM overlink_tokens
		WHERE created_by = $2
		  AND network_uid IN (SELECT uid FROM overlink_networks WHERE team_id = $1)`,
		teamID, userID)
	if err != nil {
		return 0, fmt.Errorf("delete tokens created by user: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	return int(n), nil
}

func (p *Postgres) DeleteTeamInvitesCreatedBy(ctx context.Context, teamID, userID uint64) (int, error) {
	res, err := p.db.ExecContext(ctx,
		`DELETE FROM overlink_team_invites WHERE team_id = $1 AND created_by = $2`, teamID, userID)
	if err != nil {
		return 0, fmt.Errorf("delete invites created by user: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	return int(n), nil
}

func (p *Postgres) AppendAudit(ctx context.Context, ev AuditEvent) error {
	if ev.At.IsZero() {
		ev.At = time.Now()
	}
	roles := ev.Roles
	if roles == nil {
		roles = []string{}
	}
	rolesJSON, err := json.Marshal(roles)
	if err != nil {
		return err
	}
	detail := ev.Detail
	if detail == nil {
		detail = map[string]any{}
	}
	detailJSON, err := json.Marshal(detail)
	if err != nil {
		return err
	}
	_, err = p.db.ExecContext(ctx, `
		INSERT INTO overlink_audit (at, team_id, actor_user_id, actor, roles, method, action, target, detail, ip)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
		ev.At, nullUint64(ev.TeamID), nullUint64(ev.ActorUserID), ev.Actor,
		rolesJSON, ev.Method, ev.Action, ev.Target, detailJSON, ev.IP)
	if err != nil {
		return fmt.Errorf("append audit: %w", err)
	}
	return nil
}
