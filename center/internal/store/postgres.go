package store

import (
	"bytes"
	"context"
	"database/sql"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"

	"github.com/lanmusec/teleporter/shared/acl"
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

// TryAdvisoryLock 尝试获取会话级 Postgres advisory lock（专用连接持有，
// 用于多实例后台任务互斥）。返回 ok=false 表示已被其他实例持有；release
// 解锁并归还连接，连接关闭同样释放锁。
func (p *Postgres) TryAdvisoryLock(ctx context.Context, key int64) (bool, func(context.Context) error, error) {
	conn, err := p.db.Conn(ctx)
	if err != nil {
		return false, nil, err
	}
	var ok bool
	if err := conn.QueryRowContext(ctx, "SELECT pg_try_advisory_lock($1)", key).Scan(&ok); err != nil {
		_ = conn.Close()
		return false, nil, err
	}
	if !ok {
		_ = conn.Close()
		return false, nil, nil
	}
	release := func(rctx context.Context) error {
		_, uerr := conn.ExecContext(rctx, "SELECT pg_advisory_unlock($1)", key)
		cerr := conn.Close()
		if uerr != nil {
			return uerr
		}
		return cerr
	}
	return true, release, nil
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

func nullString(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func uint64OrZero(n sql.NullInt64) uint64 {
	if !n.Valid {
		return 0
	}
	return uint64(n.Int64)
}

// placementLockKey 是 vnet placement 写入的事务级 advisory lock（跨团队全局
// 串行化"检查重叠 + 写入"）。任意常量即可，只需全仓一致。
const placementLockKey int64 = 0x6f6c706c616365 // "olplace"

func canonicalNetworkPlacement(n *Network) error {
	if n.VnetPlacement == "" {
		return nil
	}
	c, err := canonicalCIDR(n.VnetPlacement)
	if err != nil {
		return err
	}
	n.VnetPlacement = c
	return nil
}

// ensureNoPlacementOverlapTx 在同一事务内校验 placement 不与其它网络相交
// （excludeUID=0 表示不排除）。调用方必须先持有 placementLockKey。
func ensureNoPlacementOverlapTx(ctx context.Context, tx *sql.Tx, cidr string, excludeUID uint64) error {
	var conflict bool
	if err := tx.QueryRowContext(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM teleporter_networks
			WHERE vnet_placement IS NOT NULL
			  AND ($2 = 0 OR uid <> $2)
			  AND vnet_placement && $1::cidr
		)`, cidr, excludeUID).Scan(&conflict); err != nil {
		return fmt.Errorf("check vnet placement overlap: %w", err)
	}
	if conflict {
		return ErrExists
	}
	return nil
}

// —— 网络 ——

const networkColumns = `uid, id, team_id, name, created_at, default_config, config_revision, COALESCE(vnet_placement::text, ''), placement_locked`

func scanNetwork(row scanner) (Network, error) {
	var (
		n      Network
		cfgRaw []byte
	)
	if err := row.Scan(&n.UID, &n.ID, &n.TeamID, &n.Name, &n.CreatedAt, &cfgRaw, &n.ConfigRevision, &n.VnetPlacement, &n.PlacementLocked); err != nil {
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
	if err := canonicalNetworkPlacement(&n); err != nil {
		return err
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
	if n.VnetPlacement != "" {
		if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, placementLockKey); err != nil {
			return fmt.Errorf("lock vnet placements: %w", err)
		}
		if err := ensureNoPlacementOverlapTx(ctx, tx, n.VnetPlacement, 0); err != nil {
			return err
		}
	}
	res, err := tx.ExecContext(ctx, `
		INSERT INTO teleporter_networks (id, team_id, name, created_at, default_config, config_revision, vnet_placement)
		VALUES ($1, $2, $3, $4, $5, $6, $7::cidr)
		ON CONFLICT (team_id, id) DO NOTHING`,
		n.ID, n.TeamID, n.Name, n.CreatedAt, cfgJSON, n.ConfigRevision, nullString(n.VnetPlacement))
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

func (p *Postgres) CreateNetworkCapped(ctx context.Context, n Network, max int) error {
	if n.TeamID == 0 || n.ID == "" {
		return ErrInvalidArgument
	}
	if err := canonicalNetworkPlacement(&n); err != nil {
		return err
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
	if n.VnetPlacement != "" {
		if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, placementLockKey); err != nil {
			return fmt.Errorf("lock vnet placements: %w", err)
		}
	}

	var got uint64
	err = tx.QueryRowContext(ctx,
		`SELECT id FROM teleporter_teams WHERE id = $1 FOR UPDATE`, n.TeamID).Scan(&got)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	var count int
	if err := tx.QueryRowContext(ctx,
		`SELECT count(*) FROM teleporter_networks WHERE team_id = $1`, n.TeamID).Scan(&count); err != nil {
		return err
	}
	if max > 0 && count >= max {
		return ErrLimit
	}
	if n.VnetPlacement != "" {
		if err := ensureNoPlacementOverlapTx(ctx, tx, n.VnetPlacement, 0); err != nil {
			return err
		}
	}
	res, err := tx.ExecContext(ctx, `
		INSERT INTO teleporter_networks (id, team_id, name, created_at, default_config, config_revision, vnet_placement)
		VALUES ($1, $2, $3, $4, $5, $6, $7::cidr)
		ON CONFLICT (team_id, id) DO NOTHING`,
		n.ID, n.TeamID, n.Name, n.CreatedAt, cfgJSON, n.ConfigRevision, nullString(n.VnetPlacement))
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
		`SELECT `+networkColumns+` FROM teleporter_networks WHERE uid = $1`, uid))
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
		`SELECT `+networkColumns+` FROM teleporter_networks WHERE team_id = $1 AND id = $2`, teamID, id))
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
		`SELECT `+networkColumns+` FROM teleporter_networks WHERE team_id = $1 ORDER BY uid`, teamID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanNetworks(rows)
}

func (p *Postgres) ListNetworks(ctx context.Context) ([]Network, error) {
	rows, err := p.db.QueryContext(ctx,
		`SELECT `+networkColumns+` FROM teleporter_networks ORDER BY uid`)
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

	res, err := tx.ExecContext(ctx, `DELETE FROM teleporter_networks WHERE uid = $1`, uid)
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
	if _, err := tx.ExecContext(ctx, `UPDATE teleporter_meta SET revision = revision + 1`); err != nil {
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
		UPDATE teleporter_networks SET default_config = $2, config_revision = config_revision + 1
		WHERE uid = $1 RETURNING config_revision`, networkUID, cfgJSON).Scan(&rev)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrNotFound
	}
	if err != nil {
		return 0, fmt.Errorf("update network config: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE teleporter_meta SET revision = revision + 1`); err != nil {
		return 0, fmt.Errorf("bump revision: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return rev, nil
}

// —— vnet placement / peering ——

const peeringColumns = `id, network_a_uid, network_b_uid, requested_network_uid, status, requested_by, approved_by, created_at, updated_at`

func scanPeering(row scanner) (Peering, error) {
	var (
		p             Peering
		status        string
		reqNet, reqBy sql.NullInt64
		appBy         sql.NullInt64
	)
	if err := row.Scan(&p.ID, &p.NetworkAUID, &p.NetworkBUID, &reqNet, &status, &reqBy, &appBy, &p.CreatedAt, &p.UpdatedAt); err != nil {
		return Peering{}, err
	}
	p.Status = PeeringStatus(status)
	p.RequestedNetworkUID = uint64OrZero(reqNet)
	p.RequestedBy = uint64OrZero(reqBy)
	p.ApprovedBy = uint64OrZero(appBy)
	return p, nil
}

func (p *Postgres) ListVnetPlacements(ctx context.Context) ([]VnetPlacement, error) {
	rows, err := p.db.QueryContext(ctx, `
		SELECT uid, id, name, team_id, vnet_placement::text
		FROM teleporter_networks
		WHERE vnet_placement IS NOT NULL
		ORDER BY uid`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []VnetPlacement
	for rows.Next() {
		var v VnetPlacement
		if err := rows.Scan(&v.NetworkUID, &v.NetworkID, &v.NetworkName, &v.TeamID, &v.CIDR); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

func (p *Postgres) BeginNetworkRegistration(ctx context.Context, networkUID uint64) (string, error) {
	var placement sql.NullString
	err := p.db.QueryRowContext(ctx, `
		UPDATE teleporter_networks SET placement_locked = true
		WHERE uid = $1
		RETURNING vnet_placement::text`, networkUID).Scan(&placement)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", fmt.Errorf("lock vnet placement: %w", err)
	}
	if !placement.Valid {
		return "", nil
	}
	return placement.String, nil
}

func (p *Postgres) UpdateNetworkPlacement(ctx context.Context, networkUID uint64, cidr string) error {
	c, err := canonicalCIDR(cidr)
	if err != nil {
		return err
	}
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, placementLockKey); err != nil {
		return fmt.Errorf("lock vnet placements: %w", err)
	}
	var (
		got    uint64
		locked bool
	)
	err = tx.QueryRowContext(ctx,
		`SELECT uid, placement_locked FROM teleporter_networks WHERE uid = $1 FOR UPDATE`, networkUID).
		Scan(&got, &locked)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if locked {
		return ErrLocked
	}
	var nonEmpty bool
	if err := tx.QueryRowContext(ctx, `
		SELECT EXISTS (SELECT 1 FROM teleporter_nodes WHERE network_uid = $1)
		    OR EXISTS (SELECT 1 FROM teleporter_routes WHERE network_uid = $1)
		    OR EXISTS (SELECT 1 FROM teleporter_tokens WHERE network_uid = $1)`,
		networkUID).Scan(&nonEmpty); err != nil {
		return fmt.Errorf("check network empty: %w", err)
	}
	if nonEmpty {
		return ErrNotEmpty
	}
	if err := ensureNoPlacementOverlapTx(ctx, tx, c, networkUID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE teleporter_networks SET vnet_placement = $2::cidr WHERE uid = $1`, networkUID, c); err != nil {
		return fmt.Errorf("update vnet placement: %w", err)
	}
	return tx.Commit()
}

// loadPeeringEndpointTx 读取参与 peering 的网络（团队与 placement），并持有
// 共享行锁，避免校验后被并发删除（删除会级联 peering）。
func loadPeeringEndpointTx(ctx context.Context, tx *sql.Tx, uid uint64) (uint64, string, error) {
	var (
		teamID    uint64
		placement sql.NullString
	)
	err := tx.QueryRowContext(ctx,
		`SELECT team_id, vnet_placement::text FROM teleporter_networks WHERE uid = $1 FOR SHARE`, uid).
		Scan(&teamID, &placement)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, "", ErrNotFound
	}
	if err != nil {
		return 0, "", err
	}
	if !placement.Valid {
		return teamID, "", nil
	}
	return teamID, placement.String, nil
}

func (p *Postgres) CreatePeering(ctx context.Context, networkUID, targetNetworkUID, requestedBy uint64) (Peering, error) {
	if networkUID == 0 || targetNetworkUID == 0 || networkUID == targetNetworkUID {
		return Peering{}, ErrInvalidArgument
	}
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return Peering{}, err
	}
	defer tx.Rollback()

	// 规范化后按 UID 升序锁定两端网络，避免反向并发请求的锁序死锁。
	auid, buid := networkUID, targetNetworkUID
	if auid > buid {
		auid, buid = buid, auid
	}
	_, placeA, err := loadPeeringEndpointTx(ctx, tx, auid)
	if err != nil {
		return Peering{}, err
	}
	_, placeB, err := loadPeeringEndpointTx(ctx, tx, buid)
	if err != nil {
		return Peering{}, err
	}
	// 同团队/跨团队均可创建；RequestedNetworkUID 记录发起方网络，供跨团队
	// 仅目标团队审批。
	if placeA == "" || placeB == "" {
		return Peering{}, ErrPlacementRequired
	}
	if cidrsOverlap(placeA, placeB) {
		return Peering{}, ErrVnetConflict
	}

	insert := `
		INSERT INTO teleporter_peerings (network_a_uid, network_b_uid, requested_network_uid, status, requested_by, created_at, updated_at)
		VALUES ($1, $2, $3, 'pending', $4, now(), now())
		ON CONFLICT (network_a_uid, network_b_uid) DO NOTHING
		RETURNING ` + peeringColumns
	row := tx.QueryRowContext(ctx, insert, auid, buid, networkUID, nullUint64(requestedBy))
	peer, err := scanPeering(row)
	if errors.Is(err, sql.ErrNoRows) {
		row = tx.QueryRowContext(ctx,
			`SELECT `+peeringColumns+` FROM teleporter_peerings
			 WHERE network_a_uid = $1 AND network_b_uid = $2 FOR UPDATE`, auid, buid)
		peer, err = scanPeering(row)
		if err != nil {
			return Peering{}, err
		}
		if peer.Status == PeeringPending || peer.Status == PeeringActive {
			return Peering{}, ErrExists
		}
		row = tx.QueryRowContext(ctx, `
			UPDATE teleporter_peerings
			SET status = 'pending', requested_network_uid = $2, requested_by = $3,
			    approved_by = NULL, updated_at = now()
			WHERE id = $1 RETURNING `+peeringColumns, peer.ID, networkUID, nullUint64(requestedBy))
		peer, err = scanPeering(row)
	}
	if err != nil {
		return Peering{}, fmt.Errorf("create peering: %w", err)
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE teleporter_meta SET revision = revision + 1`); err != nil {
		return Peering{}, fmt.Errorf("bump revision: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return Peering{}, err
	}
	return peer, nil
}

func (p *Postgres) GetPeering(ctx context.Context, id uint64) (Peering, error) {
	peer, err := scanPeering(p.db.QueryRowContext(ctx,
		`SELECT `+peeringColumns+` FROM teleporter_peerings WHERE id = $1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return Peering{}, ErrNotFound
	}
	if err != nil {
		return Peering{}, err
	}
	return peer, nil
}

func (p *Postgres) ListPeeringsForNetwork(ctx context.Context, networkUID uint64) ([]Peering, error) {
	var exists bool
	if err := p.db.QueryRowContext(ctx,
		`SELECT EXISTS (SELECT 1 FROM teleporter_networks WHERE uid = $1)`, networkUID).Scan(&exists); err != nil {
		return nil, err
	}
	if !exists {
		return nil, ErrNotFound
	}
	rows, err := p.db.QueryContext(ctx, `
		SELECT `+peeringColumns+` FROM teleporter_peerings
		WHERE network_a_uid = $1 OR network_b_uid = $1
		ORDER BY id`, networkUID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Peering
	for rows.Next() {
		peer, err := scanPeering(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, peer)
	}
	return out, rows.Err()
}

func (p *Postgres) ListPeeringsForTeam(ctx context.Context, teamID uint64, status PeeringStatus) ([]Peering, error) {
	var exists bool
	if err := p.db.QueryRowContext(ctx,
		`SELECT EXISTS (SELECT 1 FROM teleporter_teams WHERE id = $1)`, teamID).Scan(&exists); err != nil {
		return nil, err
	}
	if !exists {
		return nil, ErrNotFound
	}
	rows, err := p.db.QueryContext(ctx, `
		SELECT p.id, p.network_a_uid, p.network_b_uid, p.requested_network_uid,
		       p.status, p.requested_by, p.approved_by, p.created_at, p.updated_at
		FROM teleporter_peerings p
		JOIN teleporter_networks na ON na.uid = p.network_a_uid
		JOIN teleporter_networks nb ON nb.uid = p.network_b_uid
		WHERE (na.team_id = $1 OR nb.team_id = $1)
		  AND ($2 = '' OR p.status = $2)
		ORDER BY p.id`, teamID, string(status))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Peering
	for rows.Next() {
		peer, err := scanPeering(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, peer)
	}
	return out, rows.Err()
}

// peeringEndpointsTx 锁定 peering 行（FOR UPDATE），并返回其两端网络的团队与
// placement（网络被删时级联删除 peering，行为 ErrNotFound）。
type peeringEndpoints struct {
	Peer       Peering
	TeamA      uint64
	TeamB      uint64
	PlacementA string
	PlacementB string
}

// decisionAllowed 报告团队能否接受/拒绝该 peering：同团队允许；跨团队只
// 允许目标（非发起方）网络所属团队；RequestedNetworkUID=0 仅回退同团队。
func (e peeringEndpoints) decisionAllowed(teamID uint64) bool {
	if e.TeamA == e.TeamB {
		return e.TeamA == teamID
	}
	switch e.Peer.RequestedNetworkUID {
	case 0:
		return false
	case e.Peer.NetworkAUID:
		return e.TeamB == teamID
	case e.Peer.NetworkBUID:
		return e.TeamA == teamID
	default:
		return false
	}
}

func lockPeeringTx(ctx context.Context, tx *sql.Tx, id uint64) (peeringEndpoints, error) {
	var (
		e              peeringEndpoints
		status         string
		reqNet, reqBy  sql.NullInt64
		appBy          sql.NullInt64
		placeA, placeB sql.NullString
	)
	err := tx.QueryRowContext(ctx, `
		SELECT p.id, p.network_a_uid, p.network_b_uid, p.requested_network_uid,
		       p.status, p.requested_by, p.approved_by,
		       p.created_at, p.updated_at, na.team_id, nb.team_id,
		       na.vnet_placement::text, nb.vnet_placement::text
		FROM teleporter_peerings p
		JOIN teleporter_networks na ON na.uid = p.network_a_uid
		JOIN teleporter_networks nb ON nb.uid = p.network_b_uid
		WHERE p.id = $1
		FOR UPDATE OF p`, id).
		Scan(&e.Peer.ID, &e.Peer.NetworkAUID, &e.Peer.NetworkBUID, &reqNet, &status, &reqBy, &appBy,
			&e.Peer.CreatedAt, &e.Peer.UpdatedAt, &e.TeamA, &e.TeamB, &placeA, &placeB)
	if errors.Is(err, sql.ErrNoRows) {
		return peeringEndpoints{}, ErrNotFound
	}
	if err != nil {
		return peeringEndpoints{}, err
	}
	e.Peer.Status = PeeringStatus(status)
	e.Peer.RequestedNetworkUID = uint64OrZero(reqNet)
	e.Peer.RequestedBy = uint64OrZero(reqBy)
	e.Peer.ApprovedBy = uint64OrZero(appBy)
	if placeA.Valid {
		e.PlacementA = placeA.String
	}
	if placeB.Valid {
		e.PlacementB = placeB.String
	}
	return e, nil
}

func (p *Postgres) AcceptPeering(ctx context.Context, teamID, peeringID, approvedBy uint64) (Peering, error) {
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return Peering{}, err
	}
	defer tx.Rollback()

	e, err := lockPeeringTx(ctx, tx, peeringID)
	if err != nil {
		return Peering{}, err
	}
	if !e.decisionAllowed(teamID) {
		return Peering{}, ErrNotFound
	}
	if e.Peer.Status != PeeringPending {
		return Peering{}, ErrPeeringNotPending
	}
	if e.PlacementA == "" || e.PlacementB == "" {
		return Peering{}, ErrPlacementRequired
	}
	if cidrsOverlap(e.PlacementA, e.PlacementB) {
		return Peering{}, ErrVnetConflict
	}
	peer, err := scanPeering(tx.QueryRowContext(ctx, `
		UPDATE teleporter_peerings
		SET status = 'active', approved_by = $2, updated_at = now()
		WHERE id = $1 RETURNING `+peeringColumns, peeringID, nullUint64(approvedBy)))
	if err != nil {
		return Peering{}, fmt.Errorf("accept peering: %w", err)
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE teleporter_meta SET revision = revision + 1`); err != nil {
		return Peering{}, fmt.Errorf("bump revision: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return Peering{}, err
	}
	return peer, nil
}

func (p *Postgres) RejectPeering(ctx context.Context, teamID, peeringID uint64) (Peering, error) {
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return Peering{}, err
	}
	defer tx.Rollback()

	e, err := lockPeeringTx(ctx, tx, peeringID)
	if err != nil {
		return Peering{}, err
	}
	if !e.decisionAllowed(teamID) {
		return Peering{}, ErrNotFound
	}
	if e.Peer.Status != PeeringPending {
		return Peering{}, ErrPeeringNotPending
	}
	peer, err := scanPeering(tx.QueryRowContext(ctx, `
		UPDATE teleporter_peerings SET status = 'rejected', updated_at = now()
		WHERE id = $1 RETURNING `+peeringColumns, peeringID))
	if err != nil {
		return Peering{}, fmt.Errorf("reject peering: %w", err)
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE teleporter_meta SET revision = revision + 1`); err != nil {
		return Peering{}, fmt.Errorf("bump revision: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return Peering{}, err
	}
	return peer, nil
}

func (p *Postgres) RevokePeering(ctx context.Context, teamID, peeringID uint64) (Peering, error) {
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return Peering{}, err
	}
	defer tx.Rollback()

	e, err := lockPeeringTx(ctx, tx, peeringID)
	if err != nil {
		return Peering{}, err
	}
	if e.TeamA != teamID && e.TeamB != teamID {
		return Peering{}, ErrNotFound
	}
	if e.Peer.Status == PeeringRevoked {
		return e.Peer, nil // 幂等
	}
	peer, err := scanPeering(tx.QueryRowContext(ctx, `
		UPDATE teleporter_peerings SET status = 'revoked', updated_at = now()
		WHERE id = $1 RETURNING `+peeringColumns, peeringID))
	if err != nil {
		return Peering{}, fmt.Errorf("revoke peering: %w", err)
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE teleporter_meta SET revision = revision + 1`); err != nil {
		return Peering{}, fmt.Errorf("bump revision: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return Peering{}, err
	}
	return peer, nil
}

func (p *Postgres) ActivePeerNetworkUIDs(ctx context.Context, networkUID uint64) ([]uint64, error) {
	var exists bool
	if err := p.db.QueryRowContext(ctx,
		`SELECT EXISTS (SELECT 1 FROM teleporter_networks WHERE uid = $1)`, networkUID).Scan(&exists); err != nil {
		return nil, err
	}
	if !exists {
		return nil, ErrNotFound
	}
	rows, err := p.db.QueryContext(ctx, `
		SELECT CASE WHEN network_a_uid = $1 THEN network_b_uid ELSE network_a_uid END
		FROM teleporter_peerings
		WHERE status = 'active' AND ($1 = network_a_uid OR $1 = network_b_uid)
		ORDER BY 1`, networkUID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []uint64
	for rows.Next() {
		var uid uint64
		if err := rows.Scan(&uid); err != nil {
			return nil, err
		}
		out = append(out, uid)
	}
	return out, rows.Err()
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
		INSERT INTO teleporter_nodes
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

	if _, err := tx.ExecContext(ctx, `DELETE FROM teleporter_routes WHERE peer_id = $1`, n.PeerID); err != nil {
		return 0, fmt.Errorf("clear routes: %w", err)
	}
	for _, v := range n.Vnets {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO teleporter_routes (vnet_cidr, real_subnet, peer_id, network_uid) VALUES ($1, $2, $3, $4)`,
			v.Cidr, v.RealSubnet, n.PeerID, n.NetworkUID); err != nil {
			return 0, fmt.Errorf("insert route %s: %w", v.Cidr, err)
		}
	}

	var rev uint64
	if err := tx.QueryRowContext(ctx,
		`UPDATE teleporter_meta SET revision = revision + 1 RETURNING revision`).Scan(&rev); err != nil {
		return 0, fmt.Errorf("bump revision: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return rev, nil
}

func (p *Postgres) TouchNode(ctx context.Context, peerID string, lastSeen time.Time, appliedConfigRev uint64, restartPending bool) error {
	res, err := p.db.ExecContext(ctx,
		`UPDATE teleporter_nodes SET last_seen = $2, applied_config_revision = $3, restart_pending = $4 WHERE peer_id = $1`,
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
		`DELETE FROM teleporter_nodes WHERE last_seen < $1 RETURNING peer_id`, before)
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
			`UPDATE teleporter_meta SET revision = revision + 1`); err != nil {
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
		FROM teleporter_nodes WHERE peer_id = $1`, peerID)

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
		FROM teleporter_nodes ORDER BY peer_id`)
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

	res, err := tx.ExecContext(ctx, `DELETE FROM teleporter_nodes WHERE peer_id = $1`, peerID)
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
	if _, err := tx.ExecContext(ctx, `DELETE FROM teleporter_routes WHERE peer_id = $1`, peerID); err != nil {
		return fmt.Errorf("delete node routes: %w", err)
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE teleporter_meta SET revision = revision + 1`); err != nil {
		return fmt.Errorf("bump revision: %w", err)
	}
	return tx.Commit()
}

func (p *Postgres) Routes(ctx context.Context) ([]Route, error) {
	rows, err := p.db.QueryContext(ctx,
		`SELECT vnet_cidr, real_subnet, peer_id, network_uid FROM teleporter_routes ORDER BY vnet_cidr`)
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
	if err := p.db.QueryRowContext(ctx, `SELECT revision FROM teleporter_meta`).Scan(&rev); err != nil {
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
		INSERT INTO teleporter_relays (peer_id, addrs, region, max_reservations, last_seen)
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
		`DELETE FROM teleporter_relays WHERE last_seen < $1 RETURNING peer_id`, before)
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
		`SELECT peer_id, addrs, region, max_reservations, last_seen FROM teleporter_relays ORDER BY peer_id`)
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
			INSERT INTO teleporter_acl (network_uid, source_vnet, dest_vnet, protocol, ports)
			VALUES ($1, $2, $3, $4, $5) RETURNING id`,
			rule.NetworkUID, rule.SourceVNet, rule.DestVNet, rule.Protocol, rule.Ports).Scan(&rule.ID)
		if err != nil {
			return acl.Rule{}, 0, fmt.Errorf("insert acl: %w", err)
		}
	} else {
		res, err := tx.ExecContext(ctx, `
			UPDATE teleporter_acl SET network_uid = $6, source_vnet = $2, dest_vnet = $3, protocol = $4, ports = $5 WHERE id = $1`,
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
		`UPDATE teleporter_meta SET revision = revision + 1 RETURNING revision`).Scan(&rev); err != nil {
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

	res, err := tx.ExecContext(ctx, `DELETE FROM teleporter_acl WHERE id = $1`, id)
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
		`UPDATE teleporter_meta SET revision = revision + 1 RETURNING revision`).Scan(&rev); err != nil {
		return 0, fmt.Errorf("bump revision: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return rev, nil
}

func (p *Postgres) ListACL(ctx context.Context) ([]acl.Rule, error) {
	rows, err := p.db.QueryContext(ctx,
		`SELECT id, network_uid, source_vnet, dest_vnet, protocol, ports FROM teleporter_acl ORDER BY id`)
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
		INSERT INTO teleporter_tokens (id, token_hash, network_uid, created_by, expires_at, uses_left, used_by, created_at)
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
		`SELECT id FROM teleporter_teams WHERE id = $1 FOR UPDATE`, teamID).Scan(&got)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	var exists bool
	if err := tx.QueryRowContext(ctx,
		`SELECT EXISTS (SELECT 1 FROM teleporter_networks WHERE uid = $1 AND team_id = $2)`,
		t.NetworkUID, teamID).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		return ErrNotFound
	}
	var count int
	if err := tx.QueryRowContext(ctx, `
		SELECT count(*) FROM teleporter_tokens t
		JOIN teleporter_networks n ON n.uid = t.network_uid
		WHERE n.team_id = $1`, teamID).Scan(&count); err != nil {
		return err
	}
	if max > 0 && count >= max {
		return ErrLimit
	}
	res, err := tx.ExecContext(ctx, `
		INSERT INTO teleporter_tokens (id, token_hash, network_uid, created_by, expires_at, uses_left, used_by, created_at)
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
		FROM teleporter_tokens ORDER BY created_at, id`)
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

func (p *Postgres) GetTokenByHash(ctx context.Context, tokenHash []byte) (Token, error) {
	var (
		t         Token
		createdBy sql.NullInt64
		usedBy    []byte
	)
	err := p.db.QueryRowContext(ctx, `
		SELECT id, network_uid, created_by, expires_at, uses_left, used_by, created_at
		FROM teleporter_tokens WHERE token_hash = $1`, tokenHash).
		Scan(&t.ID, &t.NetworkUID, &createdBy, &t.ExpiresAt, &t.UsesLeft, &usedBy, &t.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return Token{}, ErrNotFound
	}
	if err != nil {
		return Token{}, fmt.Errorf("get token by hash: %w", err)
	}
	t.CreatedBy = uint64OrZero(createdBy)
	if err := json.Unmarshal(usedBy, &t.UsedBy); err != nil {
		return Token{}, fmt.Errorf("decode used_by: %w", err)
	}
	return t, nil
}

func (p *Postgres) ConsumeToken(ctx context.Context, tokenHash []byte, peerID string, now time.Time) (Token, error) {
	var (
		t         Token
		createdBy sql.NullInt64
		usedBy    []byte
	)
	err := p.db.QueryRowContext(ctx, `
		UPDATE teleporter_tokens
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
			`SELECT expires_at, uses_left FROM teleporter_tokens WHERE token_hash = $1`, tokenHash).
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
	res, err := p.db.ExecContext(ctx, `DELETE FROM teleporter_tokens WHERE id = $1`, id)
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
		INSERT INTO teleporter_known_peers (peer_id, network_uid, first_enrolled_at)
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
		SELECT peer_id, network_uid, first_enrolled_at FROM teleporter_known_peers WHERE peer_id = $1`, peerID).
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
	res, err := p.db.ExecContext(ctx, `DELETE FROM teleporter_known_peers WHERE peer_id = $1`, peerID)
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
		SELECT peer_id, network_uid, first_enrolled_at FROM teleporter_known_peers ORDER BY peer_id`)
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
		`SELECT config, config_revision FROM teleporter_node_config WHERE peer_id = $1`, peerID).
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
		INSERT INTO teleporter_node_config (peer_id, network_uid, config, config_revision)
		VALUES ($1, $2, $3, 1)
		ON CONFLICT (peer_id) DO UPDATE SET
			network_uid = EXCLUDED.network_uid,
			config = EXCLUDED.config,
			config_revision = teleporter_node_config.config_revision + 1
		RETURNING config_revision`, peerID, networkUID, cfgJSON).Scan(&rev)
	if err != nil {
		return 0, fmt.Errorf("put node config: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE teleporter_meta SET revision = revision + 1`); err != nil {
		return 0, fmt.Errorf("bump revision: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return rev, nil
}

func (p *Postgres) DeleteNodeConfig(ctx context.Context, peerID string) error {
	res, err := p.db.ExecContext(ctx, `DELETE FROM teleporter_node_config WHERE peer_id = $1`, peerID)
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
	err := p.db.QueryRowContext(ctx, `SELECT config FROM teleporter_relay_config WHERE id = 1`).Scan(&cfgRaw)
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
		INSERT INTO teleporter_relay_config (id, config, source) VALUES (1, $1, 'platform')
		ON CONFLICT (id) DO UPDATE SET config = EXCLUDED.config, source = 'platform'`, cfgJSON)
	if err != nil {
		return fmt.Errorf("update relay config: %w", err)
	}
	return nil
}

func (p *Postgres) EnsureRelayConfig(ctx context.Context, cfg RelayConfig) (bool, error) {
	cfgJSON, err := json.Marshal(cfg)
	if err != nil {
		return false, err
	}
	// 0006 迁移会预置系统默认行（source=default）；部署种子允许覆盖一次，
	// 写入后标记 deployment，重启/平台修改不再覆盖。
	res, err := p.db.ExecContext(ctx, `
		INSERT INTO teleporter_relay_config (id, config, source) VALUES (1, $1, 'deployment')
		ON CONFLICT (id) DO UPDATE SET config = EXCLUDED.config, source = 'deployment'
		WHERE teleporter_relay_config.source = 'default'`, cfgJSON)
	if err != nil {
		return false, fmt.Errorf("ensure relay config: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

// GetAdminPasswordHash 读取 T1 遗留的 meta 管理员密码 hash。T2 迁移（0011）已
// 删除该列；对缺失列返回空串（不报错），使首启 bootstrap 继续以 config 为密码源。
func (p *Postgres) GetAdminPasswordHash(ctx context.Context) (string, error) {
	var h string
	// to_jsonb 不依赖列存在：列被删除后 ->'admin_password_hash' 返回 NULL。
	err := p.db.QueryRowContext(ctx,
		`SELECT COALESCE(to_jsonb(m) ->> 'admin_password_hash', '') FROM teleporter_meta m LIMIT 1`).Scan(&h)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("get admin password hash: %w", err)
	}
	return h, nil
}

// SetAdminPasswordHash 写入 T1 遗留的 meta 管理员密码 hash；列已被 0011 删除时
// 静默 no-op（返回 nil），保持 T1 bootstrap 兼容。
func (p *Postgres) SetAdminPasswordHash(ctx context.Context, hash string) error {
	var exists bool
	if err := p.db.QueryRowContext(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM information_schema.columns
			WHERE table_schema = current_schema()
			  AND table_name = 'teleporter_meta' AND column_name = 'admin_password_hash'
		)`).Scan(&exists); err != nil {
		return fmt.Errorf("set admin password hash: %w", err)
	}
	if !exists {
		return nil
	}
	res, err := p.db.ExecContext(ctx,
		`UPDATE teleporter_meta SET admin_password_hash = $1`, hash)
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
		INSERT INTO teleporter_users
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
		INSERT INTO teleporter_users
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
		INSERT INTO teleporter_teams (slug, name, kind, created_by, created_at)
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
		INSERT INTO teleporter_team_members (team_id, user_id, role, joined_at)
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
		`SELECT id FROM teleporter_teams WHERE id = $1 FOR UPDATE`, teamID).Scan(&got)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrNotFound
	}
	if err != nil {
		return 0, err
	}
	var hasOwner bool
	if err := tx.QueryRowContext(ctx,
		`SELECT EXISTS (SELECT 1 FROM teleporter_team_members WHERE team_id = $1 AND role = 'owner')`,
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
		INSERT INTO teleporter_team_members (team_id, user_id, role, joined_at)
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
		`SELECT id FROM teleporter_teams WHERE id = $1 FOR UPDATE`, teamID).Scan(&got)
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
		INSERT INTO teleporter_team_members (team_id, user_id, role, joined_at)
		VALUES ($1, $2, $3, now())`, teamID, userID, role); err != nil {
		return 0, fmt.Errorf("create team member: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return userID, nil
}

// —— OIDC 身份绑定 ——

// insertIdentityTx 在事务内写入绑定；任一唯一约束冲突 → ErrExists。
func insertIdentityTx(ctx context.Context, tx *sql.Tx, ident UserIdentity) error {
	if !validIdentityIdent(ident.Issuer, ident.Subject) || ident.UserID == 0 {
		return ErrInvalidArgument
	}
	if ident.CreatedAt.IsZero() {
		ident.CreatedAt = time.Now()
	}
	res, err := tx.ExecContext(ctx, `
		INSERT INTO teleporter_user_identities (issuer, subject, user_id, email, created_at)
		VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT DO NOTHING`,
		ident.Issuer, ident.Subject, ident.UserID, normalizeEmail(ident.Email), ident.CreatedAt)
	if err != nil {
		return fmt.Errorf("create user identity: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrExists
	}
	return nil
}

func scanUserIdentity(row scanner) (UserIdentity, error) {
	var ident UserIdentity
	if err := row.Scan(&ident.Issuer, &ident.Subject, &ident.UserID, &ident.Email, &ident.CreatedAt); err != nil {
		return UserIdentity{}, err
	}
	return ident, nil
}

func (p *Postgres) GetUserIdentity(ctx context.Context, issuer, subject string) (UserIdentity, error) {
	ident, err := scanUserIdentity(p.db.QueryRowContext(ctx, `
		SELECT issuer, subject, user_id, email, created_at
		FROM teleporter_user_identities WHERE issuer = $1 AND subject = $2`, issuer, subject))
	if errors.Is(err, sql.ErrNoRows) {
		return UserIdentity{}, ErrNotFound
	}
	if err != nil {
		return UserIdentity{}, err
	}
	return ident, nil
}

func (p *Postgres) GetUserIdentityByUser(ctx context.Context, userID uint64, issuer string) (UserIdentity, error) {
	ident, err := scanUserIdentity(p.db.QueryRowContext(ctx, `
		SELECT issuer, subject, user_id, email, created_at
		FROM teleporter_user_identities WHERE user_id = $1 AND issuer = $2`, userID, issuer))
	if errors.Is(err, sql.ErrNoRows) {
		return UserIdentity{}, ErrNotFound
	}
	if err != nil {
		return UserIdentity{}, err
	}
	return ident, nil
}

func (p *Postgres) CreateUserIdentity(ctx context.Context, ident UserIdentity) error {
	if !validIdentityIdent(ident.Issuer, ident.Subject) || ident.UserID == 0 {
		return ErrInvalidArgument
	}
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var got uint64
	err = tx.QueryRowContext(ctx, `SELECT id FROM teleporter_users WHERE id = $1`, ident.UserID).Scan(&got)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if err := insertIdentityTx(ctx, tx, ident); err != nil {
		return err
	}
	return tx.Commit()
}

func (p *Postgres) DeleteUserIdentity(ctx context.Context, issuer, subject string) error {
	res, err := p.db.ExecContext(ctx,
		`DELETE FROM teleporter_user_identities WHERE issuer = $1 AND subject = $2`, issuer, subject)
	if err != nil {
		return err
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

func (p *Postgres) CreateOIDCUserWithTeamOwner(ctx context.Context, u User, team Team, ident UserIdentity) (uint64, uint64, error) {
	if !validIdentityIdent(ident.Issuer, ident.Subject) {
		return 0, 0, ErrInvalidArgument
	}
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
		INSERT INTO teleporter_teams (slug, name, kind, created_by, created_at)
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
		INSERT INTO teleporter_team_members (team_id, user_id, role, joined_at)
		VALUES ($1, $2, 'owner', $3)`, teamID, userID, team.CreatedAt); err != nil {
		return 0, 0, fmt.Errorf("create team owner: %w", err)
	}
	ident.UserID = userID
	if err := insertIdentityTx(ctx, tx, ident); err != nil {
		return 0, 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, 0, err
	}
	return userID, teamID, nil
}

func (p *Postgres) CreateOIDCUserWithTeamMember(ctx context.Context, u User, teamID uint64, role TeamRole, ident UserIdentity) (uint64, error) {
	if !memberRoleValid(role) {
		if role == RoleOwner {
			return 0, ErrOwnerImmutable
		}
		return 0, ErrInvalidArgument
	}
	if !validIdentityIdent(ident.Issuer, ident.Subject) {
		return 0, ErrInvalidArgument
	}
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()

	var got uint64
	err = tx.QueryRowContext(ctx,
		`SELECT id FROM teleporter_teams WHERE id = $1 FOR UPDATE`, teamID).Scan(&got)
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
		INSERT INTO teleporter_team_members (team_id, user_id, role, joined_at)
		VALUES ($1, $2, $3, now())`, teamID, userID, role); err != nil {
		return 0, fmt.Errorf("create team member: %w", err)
	}
	ident.UserID = userID
	if err := insertIdentityTx(ctx, tx, ident); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return userID, nil
}

func (p *Postgres) GetUserByID(ctx context.Context, id uint64) (User, error) {
	u, err := scanUser(p.db.QueryRowContext(ctx,
		`SELECT `+userColumns+` FROM teleporter_users WHERE id = $1`, id))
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
		SELECT `+userColumns+` FROM teleporter_users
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
	query := `UPDATE teleporter_users SET ` + set + `, updated_at = now() WHERE id = $1`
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
		`SELECT disabled FROM teleporter_users WHERE id = $1 FOR UPDATE`, id).Scan(&disabled)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	var isOwner bool
	if err := tx.QueryRowContext(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM teleporter_team_members WHERE user_id = $1 AND role = 'owner'
		)`, id).Scan(&isOwner); err != nil {
		return err
	}
	if isOwner {
		return ErrOwnerImmutable
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE teleporter_users SET disabled = TRUE, updated_at = now() WHERE id = $1`, id); err != nil {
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
	rows, err := p.db.QueryContext(ctx, `SELECT `+userColumns+` FROM teleporter_users ORDER BY id`)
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
		`UPDATE teleporter_users SET last_login_at = $2 WHERE id = $1`, id, at)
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

// —— 平台管理员 ——

func (p *Postgres) AddPlatformAdmin(ctx context.Context, userID, grantedBy uint64) error {
	if userID == 0 {
		return ErrInvalidArgument
	}
	var disabled bool
	err := p.db.QueryRowContext(ctx,
		`SELECT disabled FROM teleporter_users WHERE id = $1`, userID).Scan(&disabled)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if disabled {
		return ErrUserDisabled
	}
	res, err := p.db.ExecContext(ctx, `
		INSERT INTO teleporter_platform_admins (user_id, granted_by, created_at)
		VALUES ($1, $2, now())
		ON CONFLICT (user_id) DO NOTHING`, userID, nullUint64(grantedBy))
	if err != nil {
		return fmt.Errorf("add platform admin: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrExists
	}
	return nil
}

func (p *Postgres) RemovePlatformAdmin(ctx context.Context, userID uint64) error {
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// 表级排他锁串行化并发撤销，保证"最后一个平台管理员"判断与删除原子。
	if _, err := tx.ExecContext(ctx, `LOCK TABLE teleporter_platform_admins IN EXCLUSIVE MODE`); err != nil {
		return fmt.Errorf("lock platform admins: %w", err)
	}
	var exists bool
	if err := tx.QueryRowContext(ctx,
		`SELECT EXISTS (SELECT 1 FROM teleporter_platform_admins WHERE user_id = $1)`, userID).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		return ErrNotFound
	}
	var count int
	if err := tx.QueryRowContext(ctx,
		`SELECT count(*) FROM teleporter_platform_admins`).Scan(&count); err != nil {
		return err
	}
	if count <= 1 {
		return ErrLastPlatformAdmin
	}
	if _, err := tx.ExecContext(ctx,
		`DELETE FROM teleporter_platform_admins WHERE user_id = $1`, userID); err != nil {
		return fmt.Errorf("remove platform admin: %w", err)
	}
	return tx.Commit()
}

func (p *Postgres) ListPlatformAdmins(ctx context.Context) ([]PlatformAdmin, error) {
	rows, err := p.db.QueryContext(ctx, `
		SELECT user_id, COALESCE(granted_by, 0), created_at
		FROM teleporter_platform_admins ORDER BY user_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PlatformAdmin
	for rows.Next() {
		var a PlatformAdmin
		if err := rows.Scan(&a.UserID, &a.GrantedBy, &a.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (p *Postgres) IsPlatformAdmin(ctx context.Context, userID uint64) (bool, error) {
	var ok bool
	err := p.db.QueryRowContext(ctx,
		`SELECT EXISTS (SELECT 1 FROM teleporter_platform_admins WHERE user_id = $1)`, userID).Scan(&ok)
	if err != nil {
		return false, err
	}
	return ok, nil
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
		`SELECT EXISTS (SELECT 1 FROM teleporter_users WHERE id = $1)`, t.UserID).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		return ErrNotFound
	}
	// 同 kind 旧令牌全部失效（resend/重新申请语义）
	if _, err := tx.ExecContext(ctx,
		`DELETE FROM teleporter_user_tokens WHERE user_id = $1 AND kind = $2`, t.UserID, t.Kind); err != nil {
		return fmt.Errorf("invalidate user tokens: %w", err)
	}
	var id uint64
	err = tx.QueryRowContext(ctx, `
		INSERT INTO teleporter_user_tokens (user_id, kind, token_hash, expires_at, created_at)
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
		UPDATE teleporter_user_tokens SET used_at = $3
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
		`DELETE FROM teleporter_user_tokens WHERE user_id = $1 AND kind = $2`, userID, kind); err != nil {
		return fmt.Errorf("delete user tokens: %w", err)
	}
	return nil
}

// —— 团队 ——

// teamColumns 与 scanTeam 的顺序一致（suspended_* 见迁移 0013）。
const teamColumns = `id, slug, name, kind, created_by, created_at,
	suspended_at, suspended_reason, suspended_by`

func scanTeam(row scanner) (Team, error) {
	var (
		t           Team
		createdBy   sql.NullInt64
		suspendedAt sql.NullTime
		suspendedBy sql.NullInt64
	)
	if err := row.Scan(&t.ID, &t.Slug, &t.Name, &t.Kind, &createdBy, &t.CreatedAt,
		&suspendedAt, &t.SuspendedReason, &suspendedBy); err != nil {
		return Team{}, err
	}
	t.CreatedBy = uint64OrZero(createdBy)
	if suspendedAt.Valid {
		at := suspendedAt.Time
		t.SuspendedAt = &at
	}
	t.SuspendedBy = uint64OrZero(suspendedBy)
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
		`SELECT disabled FROM teleporter_users WHERE id = $1`, ownerID).Scan(&disabled)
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
		INSERT INTO teleporter_teams (slug, name, kind, created_by, created_at)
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
		INSERT INTO teleporter_team_members (team_id, user_id, role, joined_at)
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
		`SELECT disabled FROM teleporter_users WHERE id = $1 FOR UPDATE`, ownerID).Scan(&disabled)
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
			`SELECT count(*) FROM teleporter_team_members WHERE user_id = $1`, ownerID).Scan(&count); err != nil {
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
		INSERT INTO teleporter_teams (slug, name, kind, created_by, created_at)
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
		INSERT INTO teleporter_team_members (team_id, user_id, role, joined_at)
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
		`SELECT `+teamColumns+` FROM teleporter_teams WHERE id = $1`, id))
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
		SELECT t.id, t.slug, t.name, t.kind, t.created_by, t.created_at,
		       t.suspended_at, t.suspended_reason, t.suspended_by
		FROM teleporter_teams t
		JOIN teleporter_team_members m ON m.team_id = t.id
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
	res, err := p.db.ExecContext(ctx, `UPDATE teleporter_teams SET name = $2 WHERE id = $1`, id, name)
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

func (p *Postgres) SetTeamSuspended(ctx context.Context, id uint64, suspended bool, reason string, by uint64, at time.Time) error {
	var (
		res sql.Result
		err error
	)
	if suspended {
		if at.IsZero() {
			at = time.Now().UTC()
		}
		res, err = p.db.ExecContext(ctx, `
			UPDATE teleporter_teams
			SET suspended_at = $2, suspended_reason = $3, suspended_by = $4
			WHERE id = $1`, id, at, reason, nullUint64(by))
	} else {
		res, err = p.db.ExecContext(ctx, `
			UPDATE teleporter_teams
			SET suspended_at = NULL, suspended_reason = '', suspended_by = NULL
			WHERE id = $1`, id)
	}
	if err != nil {
		return fmt.Errorf("set team suspended: %w", err)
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
		`SELECT id FROM teleporter_teams WHERE id = $1 FOR UPDATE`, id).Scan(&got)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	var networks int
	if err := tx.QueryRowContext(ctx,
		`SELECT count(*) FROM teleporter_networks WHERE team_id = $1`, id).Scan(&networks); err != nil {
		return err
	}
	if networks > 0 {
		return ErrNotEmpty
	}
	var pendingInvites int
	if err := tx.QueryRowContext(ctx,
		`SELECT count(*) FROM teleporter_team_invites WHERE team_id = $1 AND uses_left > 0`, id).Scan(&pendingInvites); err != nil {
		return err
	}
	if pendingInvites > 0 {
		return ErrNotEmpty
	}
	// 成员检查必须在团队行锁内：并发 AddTeamMember/接受邀请同样先锁团队行，
	// 因此要么看到新成员并拒绝删除，要么删除后其写入失败。
	var otherMembers int
	if err := tx.QueryRowContext(ctx,
		`SELECT count(*) FROM teleporter_team_members WHERE team_id = $1 AND role <> 'owner'`, id).
		Scan(&otherMembers); err != nil {
		return err
	}
	if otherMembers > 0 {
		return ErrNotEmpty
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM teleporter_teams WHERE id = $1`, id); err != nil {
		return fmt.Errorf("delete team: %w", err)
	}
	return tx.Commit()
}

func (p *Postgres) CreateTeamInvite(ctx context.Context, inv TeamInvite, tokenHash []byte) (uint64, error) {
	if inv.TeamID == 0 || !memberRoleValid(inv.Role) || inv.ExpiresAt.IsZero() || inv.UsesLeft <= 0 {
		return 0, ErrInvalidArgument
	}
	if inv.CreatedAt.IsZero() {
		inv.CreatedAt = time.Now()
	}
	var exists bool
	if err := p.db.QueryRowContext(ctx,
		`SELECT EXISTS (SELECT 1 FROM teleporter_teams WHERE id = $1)`, inv.TeamID).Scan(&exists); err != nil {
		return 0, err
	}
	if !exists {
		return 0, ErrNotFound
	}
	id, err := insertInvite(ctx, p.db, inv, tokenHash)
	if err != nil {
		return 0, err
	}
	return id, nil
}

// rowQueryer 同时适用于 *sql.DB 与 *sql.Tx（两者均返回 *sql.Row）。
type rowQueryer interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func insertInvite(ctx context.Context, q rowQueryer, inv TeamInvite, tokenHash []byte) (uint64, error) {
	var id uint64
	err := q.QueryRowContext(ctx, `
		INSERT INTO teleporter_team_invites (team_id, token_hash, role, uses_left, expires_at, created_by, created_at)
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

func (p *Postgres) CreateTeamInviteCapped(ctx context.Context, inv TeamInvite, tokenHash []byte, maxPending int) (uint64, error) {
	if inv.TeamID == 0 || !memberRoleValid(inv.Role) || inv.ExpiresAt.IsZero() || inv.UsesLeft <= 0 {
		return 0, ErrInvalidArgument
	}
	if inv.CreatedAt.IsZero() {
		inv.CreatedAt = time.Now()
	}
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()

	var got uint64
	err = tx.QueryRowContext(ctx,
		`SELECT id FROM teleporter_teams WHERE id = $1 FOR UPDATE`, inv.TeamID).Scan(&got)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrNotFound
	}
	if err != nil {
		return 0, err
	}
	if maxPending > 0 {
		var count int
		if err := tx.QueryRowContext(ctx,
			`SELECT count(*) FROM teleporter_team_invites WHERE team_id = $1 AND uses_left > 0`,
			inv.TeamID).Scan(&count); err != nil {
			return 0, err
		}
		if count >= maxPending {
			return 0, ErrLimit
		}
	}
	id, err := insertInvite(ctx, tx, inv, tokenHash)
	if err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return id, nil
}

func (p *Postgres) ListTeamInvites(ctx context.Context, teamID uint64) ([]TeamInvite, error) {
	var exists bool
	if err := p.db.QueryRowContext(ctx,
		`SELECT EXISTS (SELECT 1 FROM teleporter_teams WHERE id = $1)`, teamID).Scan(&exists); err != nil {
		return nil, err
	}
	if !exists {
		return nil, ErrNotFound
	}
	rows, err := p.db.QueryContext(ctx, `
		SELECT id, team_id, role, uses_left, expires_at, created_by, created_at
		FROM teleporter_team_invites WHERE team_id = $1 ORDER BY id`, teamID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []TeamInvite
	for rows.Next() {
		var (
			inv       TeamInvite
			createdBy sql.NullInt64
		)
		if err := rows.Scan(&inv.ID, &inv.TeamID, &inv.Role, &inv.UsesLeft, &inv.ExpiresAt, &createdBy, &inv.CreatedAt); err != nil {
			return nil, err
		}
		inv.CreatedBy = uint64OrZero(createdBy)
		out = append(out, inv)
	}
	return out, rows.Err()
}

func (p *Postgres) DeleteTeamInvite(ctx context.Context, teamID, inviteID uint64) error {
	res, err := p.db.ExecContext(ctx,
		`DELETE FROM teleporter_team_invites WHERE id = $2 AND team_id = $1`, teamID, inviteID)
	if err != nil {
		return fmt.Errorf("delete team invite: %w", err)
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

func (p *Postgres) AcceptTeamInvite(ctx context.Context, tokenHash []byte, userID uint64, now time.Time,
	maxMembers, maxTeams int, capped bool) (TeamInvite, bool, error) {
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return TeamInvite{}, false, err
	}
	defer tx.Rollback()

	// 先定位团队，按固定顺序加锁（团队 → 用户 → 邀请行）以避免与成员/owner
	// 变更事务交叉死锁；随后重新读取邀请行（可能已被并发吊销）。
	var teamID uint64
	err = tx.QueryRowContext(ctx,
		`SELECT team_id FROM teleporter_team_invites WHERE token_hash = $1`, tokenHash).Scan(&teamID)
	if errors.Is(err, sql.ErrNoRows) {
		return TeamInvite{}, false, ErrNotFound
	}
	if err != nil {
		return TeamInvite{}, false, err
	}
	var got uint64
	err = tx.QueryRowContext(ctx,
		`SELECT id FROM teleporter_teams WHERE id = $1 FOR UPDATE`, teamID).Scan(&got)
	if errors.Is(err, sql.ErrNoRows) {
		return TeamInvite{}, false, ErrNotFound
	}
	if err != nil {
		return TeamInvite{}, false, err
	}
	var disabled bool
	err = tx.QueryRowContext(ctx,
		`SELECT disabled FROM teleporter_users WHERE id = $1 FOR UPDATE`, userID).Scan(&disabled)
	if errors.Is(err, sql.ErrNoRows) {
		return TeamInvite{}, false, ErrNotFound
	}
	if err != nil {
		return TeamInvite{}, false, err
	}
	if disabled {
		return TeamInvite{}, false, ErrUserDisabled
	}

	var (
		inv       TeamInvite
		createdBy sql.NullInt64
	)
	err = tx.QueryRowContext(ctx, `
		SELECT id, team_id, role, uses_left, expires_at, created_by, created_at
		FROM teleporter_team_invites WHERE token_hash = $1 FOR UPDATE`, tokenHash).
		Scan(&inv.ID, &inv.TeamID, &inv.Role, &inv.UsesLeft, &inv.ExpiresAt, &createdBy, &inv.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return TeamInvite{}, false, ErrNotFound
	}
	if err != nil {
		return TeamInvite{}, false, err
	}
	inv.CreatedBy = uint64OrZero(createdBy)
	if !now.Before(inv.ExpiresAt) {
		return TeamInvite{}, false, ErrTokenExpired
	}
	// 已是成员：幂等成功，不扣减 uses（即使邀请已被他人用尽）。
	var curRole TeamRole
	err = tx.QueryRowContext(ctx, `
		SELECT role FROM teleporter_team_members WHERE team_id = $1 AND user_id = $2`,
		inv.TeamID, userID).Scan(&curRole)
	if err == nil {
		return inv, true, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return TeamInvite{}, false, err
	}
	if capped {
		if maxTeams > 0 {
			var count int
			if err := tx.QueryRowContext(ctx,
				`SELECT count(*) FROM teleporter_team_members WHERE user_id = $1`, userID).Scan(&count); err != nil {
				return TeamInvite{}, false, err
			}
			if count >= maxTeams {
				return TeamInvite{}, false, ErrLimit
			}
		}
		if maxMembers > 0 {
			var count int
			if err := tx.QueryRowContext(ctx,
				`SELECT count(*) FROM teleporter_team_members WHERE team_id = $1`, inv.TeamID).Scan(&count); err != nil {
				return TeamInvite{}, false, err
			}
			if count >= maxMembers {
				return TeamInvite{}, false, ErrLimit
			}
		}
	}
	if inv.UsesLeft <= 0 {
		return TeamInvite{}, false, ErrTokenExhausted
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO teleporter_team_members (team_id, user_id, role, joined_at)
		VALUES ($1, $2, $3, $4)`, inv.TeamID, userID, inv.Role, now); err != nil {
		return TeamInvite{}, false, fmt.Errorf("accept invite: insert member: %w", err)
	}
	res, err := tx.ExecContext(ctx,
		`UPDATE teleporter_team_invites SET uses_left = uses_left - 1 WHERE id = $1 AND uses_left > 0`, inv.ID)
	if err != nil {
		return TeamInvite{}, false, fmt.Errorf("accept invite: consume use: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return TeamInvite{}, false, err
	}
	if n == 0 {
		return TeamInvite{}, false, ErrTokenExhausted
	}
	if err := tx.Commit(); err != nil {
		return TeamInvite{}, false, err
	}
	inv.UsesLeft--
	return inv, false, nil
}

func (p *Postgres) CountTeamInvites(ctx context.Context, teamID uint64) (int, error) {
	var exists bool
	if err := p.db.QueryRowContext(ctx,
		`SELECT EXISTS (SELECT 1 FROM teleporter_teams WHERE id = $1)`, teamID).Scan(&exists); err != nil {
		return 0, err
	}
	if !exists {
		return 0, ErrNotFound
	}
	var n int
	if err := p.db.QueryRowContext(ctx,
		`SELECT count(*) FROM teleporter_team_invites WHERE team_id = $1 AND uses_left > 0`, teamID).Scan(&n); err != nil {
		return 0, err
	}
	return n, nil
}

func (p *Postgres) ListTeamMembers(ctx context.Context, teamID uint64) ([]TeamMember, error) {
	var exists bool
	if err := p.db.QueryRowContext(ctx,
		`SELECT EXISTS (SELECT 1 FROM teleporter_teams WHERE id = $1)`, teamID).Scan(&exists); err != nil {
		return nil, err
	}
	if !exists {
		return nil, ErrNotFound
	}
	rows, err := p.db.QueryContext(ctx, `
		SELECT team_id, user_id, role, joined_at FROM teleporter_team_members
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
		SELECT team_id, user_id, role, joined_at FROM teleporter_team_members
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
		`SELECT id FROM teleporter_teams WHERE id = $1 FOR UPDATE`, teamID).Scan(&got)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	var exists bool
	if err := tx.QueryRowContext(ctx,
		`SELECT EXISTS (SELECT 1 FROM teleporter_users WHERE id = $1)`, userID).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		return ErrNotFound
	}
	res, err := tx.ExecContext(ctx, `
		INSERT INTO teleporter_team_members (team_id, user_id, role, joined_at)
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
		`SELECT id FROM teleporter_teams WHERE id = $1 FOR UPDATE`, teamID).Scan(&got)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	var exists bool
	if err := tx.QueryRowContext(ctx,
		`SELECT EXISTS (SELECT 1 FROM teleporter_users WHERE id = $1)`, userID).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		return ErrNotFound
	}
	if maxMembers > 0 {
		var count int
		if err := tx.QueryRowContext(ctx,
			`SELECT count(*) FROM teleporter_team_members WHERE team_id = $1`, teamID).Scan(&count); err != nil {
			return err
		}
		if count >= maxMembers {
			return ErrLimit
		}
	}
	res, err := tx.ExecContext(ctx, `
		INSERT INTO teleporter_team_members (team_id, user_id, role, joined_at)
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
		`SELECT id FROM teleporter_teams WHERE id = $1 FOR UPDATE`, teamID).Scan(&got)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	var cur TeamRole
	err = tx.QueryRowContext(ctx, `
		SELECT role FROM teleporter_team_members WHERE team_id = $1 AND user_id = $2`,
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
		UPDATE teleporter_team_members SET role = $3 WHERE team_id = $1 AND user_id = $2`,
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
		`SELECT id FROM teleporter_teams WHERE id = $1 FOR UPDATE`, teamID).Scan(&got)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	var cur TeamRole
	err = tx.QueryRowContext(ctx, `
		SELECT role FROM teleporter_team_members WHERE team_id = $1 AND user_id = $2`,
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
		DELETE FROM teleporter_team_members WHERE team_id = $1 AND user_id = $2`,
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
		`SELECT id FROM teleporter_teams WHERE id = $1 FOR UPDATE`, teamID).Scan(&got)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}

	// 目标必须是团队成员（团队行锁已固定成员关系）。
	var memberRole TeamRole
	err = tx.QueryRowContext(ctx, `
		SELECT role FROM teleporter_team_members WHERE team_id = $1 AND user_id = $2`,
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
		`SELECT disabled FROM teleporter_users WHERE id = $1 FOR UPDATE`, newOwnerID).Scan(&disabled)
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
		SELECT user_id FROM teleporter_team_members WHERE team_id = $1 AND role = 'owner' FOR UPDATE`,
		teamID).Scan(&cur)
	hasOwner := err == nil
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	// 先降旧 owner（顺序颠倒会撞部分唯一索引），再升目标。
	if hasOwner && cur != newOwnerID {
		if _, err := tx.ExecContext(ctx, `
			UPDATE teleporter_team_members SET role = 'admin'
			WHERE team_id = $1 AND user_id = $2`, teamID, cur); err != nil {
			return fmt.Errorf("demote owner: %w", err)
		}
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE teleporter_team_members SET role = 'owner'
		WHERE team_id = $1 AND user_id = $2`, teamID, newOwnerID); err != nil {
		return fmt.Errorf("promote owner: %w", err)
	}
	return tx.Commit()
}

func (p *Postgres) CountUserTeams(ctx context.Context, userID uint64) (int, error) {
	var n int
	if err := p.db.QueryRowContext(ctx,
		`SELECT count(*) FROM teleporter_team_members WHERE user_id = $1`, userID).Scan(&n); err != nil {
		return 0, err
	}
	return n, nil
}

func (p *Postgres) CountTeamMembers(ctx context.Context, teamID uint64) (int, error) {
	var n int
	if err := p.db.QueryRowContext(ctx,
		`SELECT count(*) FROM teleporter_team_members WHERE team_id = $1`, teamID).Scan(&n); err != nil {
		return 0, err
	}
	return n, nil
}

func (p *Postgres) ListTeams(ctx context.Context) ([]Team, error) {
	rows, err := p.db.QueryContext(ctx,
		`SELECT `+teamColumns+` FROM teleporter_teams ORDER BY id`)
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
		SELECT team_id, user_id, role, joined_at FROM teleporter_team_members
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
		DELETE FROM teleporter_tokens
		WHERE created_by = $2
		  AND network_uid IN (SELECT uid FROM teleporter_networks WHERE team_id = $1)`,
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

func (p *Postgres) DeleteTokensForTeam(ctx context.Context, teamID uint64) (int, error) {
	res, err := p.db.ExecContext(ctx, `
		DELETE FROM teleporter_tokens
		WHERE network_uid IN (SELECT uid FROM teleporter_networks WHERE team_id = $1)`, teamID)
	if err != nil {
		return 0, fmt.Errorf("delete team tokens: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	return int(n), nil
}

// RevokeTeamNodes 在事务内删除团队全部网络的节点/路由/known_peers/节点配置/
// enroll token，递增 revision；返回删除的节点数。团队不存在 → ErrNotFound。
func (p *Postgres) RevokeTeamNodes(ctx context.Context, teamID uint64) (int, error) {
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()

	var got uint64
	err = tx.QueryRowContext(ctx,
		`SELECT id FROM teleporter_teams WHERE id = $1 FOR UPDATE`, teamID).Scan(&got)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrNotFound
	}
	if err != nil {
		return 0, err
	}
	// 先清路由（含级联之外的防御）、节点配置，再删节点。
	if _, err := tx.ExecContext(ctx, `
		DELETE FROM teleporter_routes
		WHERE network_uid IN (SELECT uid FROM teleporter_networks WHERE team_id = $1)`, teamID); err != nil {
		return 0, fmt.Errorf("revoke team routes: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		DELETE FROM teleporter_node_config
		WHERE network_uid IN (SELECT uid FROM teleporter_networks WHERE team_id = $1)`, teamID); err != nil {
		return 0, fmt.Errorf("revoke team node configs: %w", err)
	}
	res, err := tx.ExecContext(ctx, `
		DELETE FROM teleporter_nodes
		WHERE network_uid IN (SELECT uid FROM teleporter_networks WHERE team_id = $1)`, teamID)
	if err != nil {
		return 0, fmt.Errorf("revoke team nodes: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, `
		DELETE FROM teleporter_known_peers
		WHERE network_uid IN (SELECT uid FROM teleporter_networks WHERE team_id = $1)`, teamID); err != nil {
		return 0, fmt.Errorf("revoke team known peers: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		DELETE FROM teleporter_tokens
		WHERE network_uid IN (SELECT uid FROM teleporter_networks WHERE team_id = $1)`, teamID); err != nil {
		return 0, fmt.Errorf("revoke team enroll tokens: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE teleporter_meta SET revision = revision + 1`); err != nil {
		return 0, fmt.Errorf("bump revision: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return int(n), nil
}

func (p *Postgres) DeleteTeamInvitesCreatedBy(ctx context.Context, teamID, userID uint64) (int, error) {
	res, err := p.db.ExecContext(ctx,
		`DELETE FROM teleporter_team_invites WHERE team_id = $1 AND created_by = $2`, teamID, userID)
	if err != nil {
		return 0, fmt.Errorf("delete invites created by user: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	return int(n), nil
}

func (p *Postgres) DeleteTeamInvites(ctx context.Context, teamID uint64) (int, error) {
	res, err := p.db.ExecContext(ctx,
		`DELETE FROM teleporter_team_invites WHERE team_id = $1`, teamID)
	if err != nil {
		return 0, fmt.Errorf("delete team invites: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	return int(n), nil
}

// —— API Token（机器凭据）——

func (p *Postgres) CreateAPITokenCapped(ctx context.Context, tok APIToken, tokenHash []byte, maxPerUserTeam int) (uint64, error) {
	if tok.UserID == 0 || tok.TeamID == 0 {
		return 0, ErrInvalidArgument
	}
	if tok.CreatedAt.IsZero() {
		tok.CreatedAt = time.Now()
	}
	var expires any
	if tok.ExpiresAt != nil {
		expires = *tok.ExpiresAt
	}
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()

	// (user, team) 行锁：固定顺序先团队后用户，串行化同用户/同团队的并发创建。
	var got uint64
	err = tx.QueryRowContext(ctx,
		`SELECT id FROM teleporter_teams WHERE id = $1 FOR UPDATE`, tok.TeamID).Scan(&got)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrNotFound
	}
	if err != nil {
		return 0, err
	}
	err = tx.QueryRowContext(ctx,
		`SELECT id FROM teleporter_users WHERE id = $1 FOR UPDATE`, tok.UserID).Scan(&got)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrNotFound
	}
	if err != nil {
		return 0, err
	}
	if maxPerUserTeam > 0 {
		var count int
		if err := tx.QueryRowContext(ctx,
			`SELECT count(*) FROM teleporter_api_tokens WHERE user_id = $1 AND team_id = $2`,
			tok.UserID, tok.TeamID).Scan(&count); err != nil {
			return 0, err
		}
		if count >= maxPerUserTeam {
			return 0, ErrLimit
		}
	}
	var id uint64
	err = tx.QueryRowContext(ctx, `
		INSERT INTO teleporter_api_tokens (user_id, team_id, name, token_hash, expires_at, created_at)
		VALUES ($1, $2, $3, $4, $5, $6)
		ON CONFLICT (token_hash) DO NOTHING
		RETURNING id`,
		tok.UserID, tok.TeamID, tok.Name, tokenHash, expires, tok.CreatedAt).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrExists
	}
	if err != nil {
		return 0, fmt.Errorf("create api token: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return id, nil
}

const apiTokenColumns = `id, user_id, team_id, name, expires_at, last_used_at, created_at`

func scanAPIToken(row scanner) (APIToken, error) {
	var (
		t        APIToken
		expires  sql.NullTime
		lastUsed sql.NullTime
	)
	if err := row.Scan(&t.ID, &t.UserID, &t.TeamID, &t.Name, &expires, &lastUsed, &t.CreatedAt); err != nil {
		return APIToken{}, err
	}
	if expires.Valid {
		v := expires.Time
		t.ExpiresAt = &v
	}
	if lastUsed.Valid {
		v := lastUsed.Time
		t.LastUsedAt = &v
	}
	return t, nil
}

func (p *Postgres) ListAPITokens(ctx context.Context, userID, teamID uint64) ([]APIToken, error) {
	rows, err := p.db.QueryContext(ctx, `
		SELECT `+apiTokenColumns+` FROM teleporter_api_tokens
		WHERE user_id = $1 AND team_id = $2 ORDER BY id`, userID, teamID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []APIToken
	for rows.Next() {
		t, err := scanAPIToken(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (p *Postgres) DeleteAPIToken(ctx context.Context, userID, teamID, id uint64) error {
	res, err := p.db.ExecContext(ctx,
		`DELETE FROM teleporter_api_tokens WHERE id = $3 AND user_id = $1 AND team_id = $2`,
		userID, teamID, id)
	if err != nil {
		return fmt.Errorf("delete api token: %w", err)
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

func (p *Postgres) GetAPITokenByHash(ctx context.Context, tokenHash []byte) (APIToken, error) {
	t, err := scanAPIToken(p.db.QueryRowContext(ctx,
		`SELECT `+apiTokenColumns+` FROM teleporter_api_tokens WHERE token_hash = $1`, tokenHash))
	if errors.Is(err, sql.ErrNoRows) {
		return APIToken{}, ErrNotFound
	}
	if err != nil {
		return APIToken{}, err
	}
	return t, nil
}

func (p *Postgres) TouchAPIToken(ctx context.Context, id uint64, at time.Time) error {
	res, err := p.db.ExecContext(ctx,
		`UPDATE teleporter_api_tokens SET last_used_at = $2 WHERE id = $1`, id, at)
	if err != nil {
		return fmt.Errorf("touch api token: %w", err)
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

func (p *Postgres) DeleteAPITokensForUser(ctx context.Context, userID uint64) (int, error) {
	res, err := p.db.ExecContext(ctx,
		`DELETE FROM teleporter_api_tokens WHERE user_id = $1`, userID)
	if err != nil {
		return 0, fmt.Errorf("delete api tokens for user: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	return int(n), nil
}

func (p *Postgres) DeleteAPITokensForUserTeam(ctx context.Context, userID, teamID uint64) (int, error) {
	res, err := p.db.ExecContext(ctx,
		`DELETE FROM teleporter_api_tokens WHERE user_id = $1 AND team_id = $2`, userID, teamID)
	if err != nil {
		return 0, fmt.Errorf("delete api tokens for user/team: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	return int(n), nil
}

func (p *Postgres) DeleteAPITokensForTeam(ctx context.Context, teamID uint64) (int, error) {
	res, err := p.db.ExecContext(ctx,
		`DELETE FROM teleporter_api_tokens WHERE team_id = $1`, teamID)
	if err != nil {
		return 0, fmt.Errorf("delete api tokens for team: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	return int(n), nil
}

// —— TOTP 恢复码 ——

func (p *Postgres) SetUserRecoveryCodes(ctx context.Context, userID uint64, codeHashes [][]byte) error {
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var exists bool
	if err := tx.QueryRowContext(ctx,
		`SELECT EXISTS (SELECT 1 FROM teleporter_users WHERE id = $1)`, userID).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		return ErrNotFound
	}
	if _, err := tx.ExecContext(ctx,
		`DELETE FROM teleporter_user_recovery_codes WHERE user_id = $1`, userID); err != nil {
		return fmt.Errorf("clear recovery codes: %w", err)
	}
	for _, h := range codeHashes {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO teleporter_user_recovery_codes (user_id, code_hash)
			VALUES ($1, $2) ON CONFLICT DO NOTHING`, userID, h); err != nil {
			return fmt.Errorf("insert recovery code: %w", err)
		}
	}
	return tx.Commit()
}

func (p *Postgres) ConsumeRecoveryCode(ctx context.Context, userID uint64, codeHash []byte, now time.Time) error {
	res, err := p.db.ExecContext(ctx, `
		UPDATE teleporter_user_recovery_codes SET used_at = $3
		WHERE user_id = $1 AND code_hash = $2 AND used_at IS NULL`, userID, codeHash, now)
	if err != nil {
		return fmt.Errorf("consume recovery code: %w", err)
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

func (p *Postgres) DeleteUserRecoveryCodes(ctx context.Context, userID uint64) error {
	if _, err := p.db.ExecContext(ctx,
		`DELETE FROM teleporter_user_recovery_codes WHERE user_id = $1`, userID); err != nil {
		return fmt.Errorf("delete recovery codes: %w", err)
	}
	return nil
}

// —— 未验证账号清理 ——

// DeleteUnverifiedUsersBefore 删除 email_verified=false 且 created_at<before 的用户。
// 决策与 Mem 实现一致：
//   - 仍是任一非个人团队 owner 的用户跳过（会破坏"每团队恰 1 owner"不变量）。
//   - 平台管理员跳过（最后一个平台管理员不可被隐式删除）。
//   - 其拥有的个人团队连同网络级联删除（个人团队按设计单成员；未验证用户无法
//     通过业务 API 邀请他人）。
//   - 其余引用按外键语义处理（created_by → NULL），审计保留。
func (p *Postgres) DeleteUnverifiedUsersBefore(ctx context.Context, before time.Time) (int, error) {
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()

	rows, err := tx.QueryContext(ctx, `
		SELECT u.id FROM teleporter_users u
		WHERE NOT u.email_verified AND u.created_at < $1
		  AND NOT EXISTS (
			SELECT 1 FROM teleporter_team_members m
			JOIN teleporter_teams t ON t.id = m.team_id
			WHERE m.user_id = u.id AND m.role = 'owner' AND t.kind <> 'personal')
		  AND NOT EXISTS (
			SELECT 1 FROM teleporter_platform_admins a WHERE a.user_id = u.id)
		ORDER BY u.id
		FOR UPDATE OF u`, before)
	if err != nil {
		return 0, fmt.Errorf("list unverified users: %w", err)
	}
	var ids []uint64
	for rows.Next() {
		var id uint64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return 0, err
		}
		ids = append(ids, id)
	}
	if err := rows.Close(); err != nil {
		return 0, err
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}

	for _, id := range ids {
		teamRows, err := tx.QueryContext(ctx, `
			SELECT t.id FROM teleporter_teams t
			JOIN teleporter_team_members m ON m.team_id = t.id
			WHERE m.user_id = $1 AND m.role = 'owner' AND t.kind = 'personal'`, id)
		if err != nil {
			return 0, fmt.Errorf("list personal teams: %w", err)
		}
		var teamIDs []uint64
		for teamRows.Next() {
			var tid uint64
			if err := teamRows.Scan(&tid); err != nil {
				teamRows.Close()
				return 0, err
			}
			teamIDs = append(teamIDs, tid)
		}
		if err := teamRows.Close(); err != nil {
			return 0, err
		}
		if err := teamRows.Err(); err != nil {
			return 0, err
		}
		for _, tid := range teamIDs {
			// 网络 team_id 为 ON DELETE RESTRICT；先删网络（级联子表）再删团队。
			netRows, err := tx.QueryContext(ctx,
				`DELETE FROM teleporter_networks WHERE team_id = $1 RETURNING uid`, tid)
			if err != nil {
				return 0, fmt.Errorf("delete personal team networks: %w", err)
			}
			deletedNet := false
			for netRows.Next() {
				deletedNet = true
			}
			if err := netRows.Close(); err != nil {
				return 0, err
			}
			if err := netRows.Err(); err != nil {
				return 0, err
			}
			if deletedNet {
				if _, err := tx.ExecContext(ctx,
					`UPDATE teleporter_meta SET revision = revision + 1`); err != nil {
					return 0, fmt.Errorf("bump revision: %w", err)
				}
			}
			if _, err := tx.ExecContext(ctx, `DELETE FROM teleporter_teams WHERE id = $1`, tid); err != nil {
				return 0, fmt.Errorf("delete personal team: %w", err)
			}
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM teleporter_users WHERE id = $1`, id); err != nil {
			return 0, fmt.Errorf("delete unverified user: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return len(ids), nil
}

const auditSelectColumns = `
	id, at, scope, COALESCE(team_id, 0), COALESCE(actor_user_id, 0), actor, roles,
	method, action, target, detail, ip,
	COALESCE(chain_seq, 0), hash_version, prev_hash, hash`

// appendAuditTx 在调用方事务内串行链化一条审计：链头 insert-if-absent →
// SELECT ... FOR UPDATE → seq+1 → canonical → hash → 插入行 → 更新链头。
func (p *Postgres) appendAuditTx(ctx context.Context, tx *sql.Tx, ev AuditEvent) (AuditEvent, error) {
	ev, scopeID, err := normalizeAuditEvent(ev)
	if err != nil {
		return AuditEvent{}, err
	}
	ev.ChainSeq, ev.HashVersion, ev.PrevHash, ev.Hash = 0, 0, nil, nil

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO teleporter_audit_heads (scope, scope_id) VALUES ($1, $2)
		ON CONFLICT (scope, scope_id) DO NOTHING`, ev.Scope, scopeID); err != nil {
		return AuditEvent{}, fmt.Errorf("ensure audit head: %w", err)
	}
	var (
		lastHash []byte
		lastSeq  sql.NullInt64
	)
	if err := tx.QueryRowContext(ctx, `
		SELECT last_hash, last_seq FROM teleporter_audit_heads
		WHERE scope = $1 AND scope_id = $2 FOR UPDATE`, ev.Scope, scopeID).Scan(&lastHash, &lastSeq); err != nil {
		return AuditEvent{}, fmt.Errorf("lock audit head: %w", err)
	}
	prev := normalizeHash(lastHash)
	seq := int64(1)
	if lastSeq.Valid {
		seq = lastSeq.Int64 + 1
	}
	ev.ChainSeq = seq
	ev.HashVersion = auditHashVersionV1
	ev.PrevHash = prev

	detailJSON, err := auditDetailJSON(ev.Detail)
	if err != nil {
		return AuditEvent{}, err
	}
	// 用 PostgreSQL 的 jsonb 规范文本参与哈希：追加与校验读取同一列文本，
	// 避免 Go 数字/空白表示差异导致误报。
	var detailText string
	if err := tx.QueryRowContext(ctx, `SELECT ($1::jsonb)::text`, detailJSON).Scan(&detailText); err != nil {
		return AuditEvent{}, fmt.Errorf("canonicalize audit detail: %w", err)
	}
	canonical, err := canonicalAuditBytes(ev, []byte(detailText))
	if err != nil {
		return AuditEvent{}, err
	}
	ev.Hash = auditChainHash(prev, canonical)

	rolesJSON, err := json.Marshal(ev.Roles)
	if err != nil {
		return AuditEvent{}, err
	}
	if err := tx.QueryRowContext(ctx, `
		INSERT INTO teleporter_audit
			(at, scope, team_id, actor_user_id, actor, roles, method, action, target, detail, ip,
			 prev_hash, hash, chain_seq, hash_version)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)
		RETURNING id`,
		ev.At, ev.Scope, nullUint64(ev.TeamID), nullUint64(ev.ActorUserID), ev.Actor,
		rolesJSON, ev.Method, ev.Action, ev.Target, detailJSON, ev.IP,
		ev.PrevHash, ev.Hash, ev.ChainSeq, ev.HashVersion).Scan(&ev.ID); err != nil {
		return AuditEvent{}, fmt.Errorf("append audit: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE teleporter_audit_heads
		SET last_hash = $3, last_seq = $4, hash_version = $5, updated_at = now()
		WHERE scope = $1 AND scope_id = $2`,
		ev.Scope, scopeID, ev.Hash, ev.ChainSeq, ev.HashVersion); err != nil {
		return AuditEvent{}, fmt.Errorf("update audit head: %w", err)
	}
	return ev, nil
}

func (p *Postgres) AppendAudit(ctx context.Context, ev AuditEvent) error {
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := p.appendAuditTx(ctx, tx, ev); err != nil {
		return err
	}
	return tx.Commit()
}

func (p *Postgres) AppendAuditOutbox(ctx context.Context, ev AuditEvent) error {
	ev, scopeID, err := normalizeAuditEvent(ev)
	if err != nil {
		return err
	}
	ev.ChainSeq, ev.HashVersion, ev.PrevHash, ev.Hash = 0, 0, nil, nil
	payload, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	if _, err := p.db.ExecContext(ctx, `
		INSERT INTO teleporter_audit_outbox (scope, scope_id, payload)
		VALUES ($1, $2, $3)`, ev.Scope, scopeID, payload); err != nil {
		return fmt.Errorf("append audit outbox: %w", err)
	}
	return nil
}

// ProcessAuditOutbox 逐行事务：链化 + 标记 processed 同事务提交（崩溃时不丢
// 不重）；失败回滚后单独累加 attempts/last_error，本轮跳过该行继续下一条。
// attempts 达到 auditOutboxMaxAttempts 的毒行不再被选中，后续行不会被饿死。
func (p *Postgres) ProcessAuditOutbox(ctx context.Context, limit int) (int, error) {
	if limit <= 0 {
		limit = defaultAuditOutboxBatch
	}
	processed := 0
	attempted := 0
	var firstErr error
	cursor := uint64(0)
	for processed < limit && attempted < limit {
		attempted++
		tx, err := p.db.BeginTx(ctx, nil)
		if err != nil {
			return processed, err
		}
		var (
			id      uint64
			payload []byte
		)
		err = tx.QueryRowContext(ctx, `
			SELECT id, payload FROM teleporter_audit_outbox
			WHERE processed_at IS NULL AND attempts < $2 AND id > $1
			ORDER BY id LIMIT 1
			FOR UPDATE SKIP LOCKED`, cursor, auditOutboxMaxAttempts).Scan(&id, &payload)
		if errors.Is(err, sql.ErrNoRows) {
			_ = tx.Rollback()
			return processed, firstErr
		}
		if err != nil {
			_ = tx.Rollback()
			return processed, err
		}
		cursor = id
		var ev AuditEvent
		if err := decodeAuditEventJSON(payload, &ev); err != nil {
			_ = tx.Rollback()
			p.markAuditOutboxFailure(ctx, id, err)
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if _, err := p.appendAuditTx(ctx, tx, ev); err != nil {
			_ = tx.Rollback()
			p.markAuditOutboxFailure(ctx, id, err)
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if _, err := tx.ExecContext(ctx, `
			UPDATE teleporter_audit_outbox SET processed_at = now() WHERE id = $1`, id); err != nil {
			_ = tx.Rollback()
			p.markAuditOutboxFailure(ctx, id, err)
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if err := tx.Commit(); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		processed++
	}
	return processed, firstErr
}

func (p *Postgres) markAuditOutboxFailure(ctx context.Context, id uint64, cause error) {
	msg := cause.Error()
	if len(msg) > 1000 {
		msg = msg[:1000]
	}
	_, _ = p.db.ExecContext(ctx, `
		UPDATE teleporter_audit_outbox
		SET attempts = attempts + 1, last_error = $2
		WHERE id = $1 AND processed_at IS NULL`, id, msg)
}

func (p *Postgres) VerifyAudit(ctx context.Context, scope string, scopeID uint64) ([]AuditBreak, error) {
	rows, err := p.db.QueryContext(ctx, `
		SELECT `+auditSelectColumns+`
		FROM teleporter_audit
		WHERE scope = $1 AND COALESCE(team_id, 0) = $2
		  AND hash_version > 0 AND chain_seq IS NOT NULL
		ORDER BY chain_seq ASC`, scope, scopeID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	v := newAuditVerifier(scope, scopeID)
	for rows.Next() {
		ev, detailRaw, err := scanAuditChainRow(rows)
		if err != nil {
			return nil, err
		}
		v.add(ev, detailRaw)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	var (
		lastHash []byte
		lastSeq  sql.NullInt64
		version  sql.NullInt64
	)
	err = p.db.QueryRowContext(ctx, `
		SELECT last_hash, last_seq, hash_version FROM teleporter_audit_heads
		WHERE scope = $1 AND scope_id = $2`, scope, scopeID).Scan(&lastHash, &lastSeq, &version)
	var head *auditHead
	switch {
	case errors.Is(err, sql.ErrNoRows):
	case err != nil:
		return nil, err
	default:
		head = &auditHead{LastHash: lastHash, LastSeq: lastSeq.Int64, HashVersion: int(version.Int64)}
	}
	return v.finish(head), nil
}

func (p *Postgres) VerifyAll(ctx context.Context) ([]AuditBreak, error) {
	rows, err := p.db.QueryContext(ctx, `
		SELECT scope, COALESCE(team_id, 0) FROM teleporter_audit
		WHERE hash_version > 0 AND chain_seq IS NOT NULL
		UNION
		SELECT scope, scope_id FROM teleporter_audit_heads
		ORDER BY 1, 2`)
	if err != nil {
		return nil, err
	}
	type chainRef struct {
		scope   string
		scopeID uint64
	}
	var refs []chainRef
	for rows.Next() {
		var ref chainRef
		if err := rows.Scan(&ref.scope, &ref.scopeID); err != nil {
			rows.Close()
			return nil, err
		}
		refs = append(refs, ref)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	var breaks []AuditBreak
	for _, ref := range refs {
		b, err := p.VerifyAudit(ctx, ref.scope, ref.scopeID)
		if err != nil {
			return nil, err
		}
		breaks = append(breaks, b...)
	}
	return breaks, nil
}

// auditRangeWhere 构造导出范围过滤的 WHERE 子句与参数（$n 从 1 开始）。
func auditRangeWhere(f AuditRangeFilter) (string, []any) {
	args := make([]any, 0, 6)
	conds := make([]string, 0, 6)
	add := func(cond string, v any) {
		args = append(args, v)
		conds = append(conds, fmt.Sprintf(cond, len(args)))
	}
	if f.Scope != "" {
		add("scope = $%d", f.Scope)
	}
	if f.TeamID != 0 {
		add("team_id = $%d", f.TeamID)
	}
	if !f.From.IsZero() {
		add("at >= $%d", f.From)
	}
	if !f.To.IsZero() {
		add("at <= $%d", f.To)
	}
	if f.AfterID > 0 {
		add("id > $%d", f.AfterID)
	}
	if len(conds) == 0 {
		return "", args
	}
	return " WHERE " + strings.Join(conds, " AND "), args
}

func (p *Postgres) ListAuditRange(ctx context.Context, f AuditRangeFilter) ([]AuditEvent, error) {
	limit := f.Limit
	if limit <= 0 {
		limit = defaultAuditRangeLimit
	}
	if limit > maxAuditRangeLimit {
		limit = maxAuditRangeLimit
	}
	where, args := auditRangeWhere(f)
	q := `SELECT ` + auditSelectColumns + ` FROM teleporter_audit` + where +
		fmt.Sprintf(` ORDER BY id ASC LIMIT %d`, limit)
	rows, err := p.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanAuditRows(rows)
}

func (p *Postgres) CountAuditRange(ctx context.Context, f AuditRangeFilter, limit int) (int, error) {
	if limit <= 0 {
		limit = defaultAuditRangeLimit
	}
	where, args := auditRangeWhere(f)
	var n int
	if err := p.db.QueryRowContext(ctx,
		fmt.Sprintf(`SELECT count(*) FROM (SELECT 1 FROM teleporter_audit%s ORDER BY id ASC LIMIT %d) t`,
			where, limit+1), args...).Scan(&n); err != nil {
		return 0, err
	}
	return n, nil
}

func (p *Postgres) ListTeamAudit(ctx context.Context, teamID uint64, limit int, beforeID uint64) ([]AuditEvent, error) {
	limit = clampAuditLimit(limit)
	q := `
		SELECT ` + auditSelectColumns + `
		FROM teleporter_audit
		WHERE team_id = $1`
	args := []any{teamID}
	if beforeID > 0 {
		q += ` AND id < $2`
		args = append(args, beforeID)
	}
	q += fmt.Sprintf(` ORDER BY id DESC LIMIT %d`, limit)
	rows, err := p.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanAuditRows(rows)
}

func (p *Postgres) ListAudit(ctx context.Context, f AuditFilter) ([]AuditEvent, error) {
	limit := clampAuditLimit(f.Limit)
	args := make([]any, 0, 5)
	conds := make([]string, 0, 5)
	add := func(cond string, v any) {
		args = append(args, v)
		conds = append(conds, fmt.Sprintf(cond, len(args)))
	}
	if f.Scope != "" {
		add("scope = $%d", f.Scope)
	}
	if f.TeamID != 0 {
		add("team_id = $%d", f.TeamID)
	}
	if f.Actor != "" {
		add("actor = $%d", f.Actor)
	}
	if f.Action != "" {
		add("action = $%d", f.Action)
	}
	if f.BeforeID > 0 {
		add("id < $%d", f.BeforeID)
	}
	q := `
		SELECT ` + auditSelectColumns + `
		FROM teleporter_audit`
	if len(conds) > 0 {
		q += " WHERE " + strings.Join(conds, " AND ")
	}
	q += fmt.Sprintf(` ORDER BY id DESC LIMIT %d`, limit)
	rows, err := p.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanAuditRows(rows)
}

// scanAuditChainRow 扫描一行并保留 detail 的原始 jsonb 文本（哈希校验用）。
func scanAuditChainRow(row scanner) (AuditEvent, []byte, error) {
	var (
		ev        AuditEvent
		rolesRaw  []byte
		detailRaw []byte
	)
	if err := row.Scan(&ev.ID, &ev.At, &ev.Scope, &ev.TeamID, &ev.ActorUserID, &ev.Actor, &rolesRaw,
		&ev.Method, &ev.Action, &ev.Target, &detailRaw, &ev.IP,
		&ev.ChainSeq, &ev.HashVersion, &ev.PrevHash, &ev.Hash); err != nil {
		return AuditEvent{}, nil, err
	}
	if err := json.Unmarshal(rolesRaw, &ev.Roles); err != nil {
		return AuditEvent{}, nil, fmt.Errorf("decode audit roles: %w", err)
	}
	if len(detailRaw) > 0 {
		dec := json.NewDecoder(bytes.NewReader(detailRaw))
		dec.UseNumber()
		if err := dec.Decode(&ev.Detail); err != nil {
			return AuditEvent{}, nil, fmt.Errorf("decode audit detail: %w", err)
		}
	} else {
		ev.Detail = map[string]any{}
	}
	return ev, detailRaw, nil
}

func scanAuditRows(rows *sql.Rows) ([]AuditEvent, error) {
	var out []AuditEvent
	for rows.Next() {
		ev, _, err := scanAuditChainRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, ev)
	}
	return out, rows.Err()
}
