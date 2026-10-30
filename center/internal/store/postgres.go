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

	"github.com/jackc/pgx/v5/pgconn"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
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

// TryAdvisoryLock attempts to acquire a session-level Postgres advisory lock
// (held by a dedicated connection, used to mutex background tasks across
// instances). ok=false means another instance already holds it; release unlocks
// and returns the connection, and closing the connection also releases the lock.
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

func uint64OrZero(n sql.NullInt64) uint64 {
	if !n.Valid {
		return 0
	}
	return uint64(n.Int64)
}

// adminInvariantLockKey is the transaction-level advisory lock for all user
// role/disable changes. SetUserRole / SetUserDisabled perform "count + write"
// inside this lock, keeping the last-admin invariant under concurrency.
const adminInvariantLockKey int64 = 0x6f6c61646d696e // "oladmin"

// —— Networks ——

const networkColumns = `uid, id, name, owner_user_id, created_at`

func scanNetwork(row scanner) (Network, error) {
	var n Network
	if err := row.Scan(&n.UID, &n.ID, &n.Name, &n.OwnerUserID, &n.CreatedAt); err != nil {
		return Network{}, err
	}
	return n, nil
}

func (p *Postgres) CreateNetwork(ctx context.Context, n Network) error {
	if n.OwnerUserID == 0 || n.ID == "" {
		return ErrInvalidArgument
	}
	if n.CreatedAt.IsZero() {
		n.CreatedAt = time.Now()
	}
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var got uint64
	err = tx.QueryRowContext(ctx,
		`SELECT id FROM teleporter_users WHERE id = $1`, n.OwnerUserID).Scan(&got)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, `
		INSERT INTO teleporter_networks (id, name, owner_user_id, created_at)
		VALUES ($1, $2, $3, $4)
		ON CONFLICT (id) DO NOTHING`,
		n.ID, n.Name, n.OwnerUserID, n.CreatedAt)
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

func (p *Postgres) GetNetworkByID(ctx context.Context, id string) (Network, error) {
	n, err := scanNetwork(p.db.QueryRowContext(ctx,
		`SELECT `+networkColumns+` FROM teleporter_networks WHERE id = $1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return Network{}, ErrNotFound
	}
	if err != nil {
		return Network{}, err
	}
	return n, nil
}

func (p *Postgres) ListNetworksForUser(ctx context.Context, userID uint64) ([]Network, error) {
	rows, err := p.db.QueryContext(ctx, `
		SELECT `+networkColumns+`
		FROM teleporter_networks n
		WHERE n.owner_user_id = $1
		   OR EXISTS (
				SELECT 1 FROM teleporter_network_members m
				WHERE m.network_uid = n.uid AND m.user_id = $1)
		ORDER BY n.uid`, userID)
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

// —— Network read-only members ——

func (p *Postgres) ListNetworkMembers(ctx context.Context, networkUID uint64) ([]NetworkMember, error) {
	var exists bool
	if err := p.db.QueryRowContext(ctx,
		`SELECT EXISTS (SELECT 1 FROM teleporter_networks WHERE uid = $1)`, networkUID).Scan(&exists); err != nil {
		return nil, err
	}
	if !exists {
		return nil, ErrNotFound
	}
	rows, err := p.db.QueryContext(ctx, `
		SELECT m.network_uid, m.user_id, COALESCE(m.added_by, 0), m.added_at, u.username
		FROM teleporter_network_members m
		JOIN teleporter_users u ON u.id = m.user_id
		WHERE m.network_uid = $1
		ORDER BY m.user_id`, networkUID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []NetworkMember
	for rows.Next() {
		var m NetworkMember
		if err := rows.Scan(&m.NetworkUID, &m.UserID, &m.AddedBy, &m.AddedAt, &m.Username); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

func (p *Postgres) GetNetworkMember(ctx context.Context, networkUID, userID uint64) (NetworkMember, error) {
	var m NetworkMember
	err := p.db.QueryRowContext(ctx, `
		SELECT m.network_uid, m.user_id, COALESCE(m.added_by, 0), m.added_at, u.username
		FROM teleporter_network_members m
		JOIN teleporter_users u ON u.id = m.user_id
		WHERE m.network_uid = $1 AND m.user_id = $2`, networkUID, userID).
		Scan(&m.NetworkUID, &m.UserID, &m.AddedBy, &m.AddedAt, &m.Username)
	if errors.Is(err, sql.ErrNoRows) {
		return NetworkMember{}, ErrNotFound
	}
	if err != nil {
		return NetworkMember{}, err
	}
	return m, nil
}

func (p *Postgres) AddNetworkMember(ctx context.Context, networkUID, userID, addedBy uint64) error {
	if networkUID == 0 || userID == 0 {
		return ErrInvalidArgument
	}
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var got uint64
	err = tx.QueryRowContext(ctx,
		`SELECT uid FROM teleporter_networks WHERE uid = $1 FOR SHARE`, networkUID).Scan(&got)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	var disabled bool
	err = tx.QueryRowContext(ctx,
		`SELECT disabled FROM teleporter_users WHERE id = $1 FOR SHARE`, userID).Scan(&disabled)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if disabled {
		return ErrUserDisabled
	}
	if addedBy != 0 {
		err = tx.QueryRowContext(ctx,
			`SELECT id FROM teleporter_users WHERE id = $1 FOR SHARE`, addedBy).Scan(&got)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
	}
	res, err := tx.ExecContext(ctx, `
		INSERT INTO teleporter_network_members (network_uid, user_id, added_by, added_at)
		VALUES ($1, $2, $3, now())
		ON CONFLICT (network_uid, user_id) DO NOTHING`,
		networkUID, userID, nullUint64(addedBy))
	if err != nil {
		return fmt.Errorf("add network member: %w", err)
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

func (p *Postgres) RemoveNetworkMember(ctx context.Context, networkUID, userID uint64) error {
	var exists bool
	if err := p.db.QueryRowContext(ctx,
		`SELECT EXISTS (SELECT 1 FROM teleporter_networks WHERE uid = $1)`, networkUID).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		return ErrNotFound
	}
	res, err := p.db.ExecContext(ctx,
		`DELETE FROM teleporter_network_members WHERE network_uid = $1 AND user_id = $2`, networkUID, userID)
	if err != nil {
		return fmt.Errorf("remove network member: %w", err)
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

// —— Nodes / routing ——

func (p *Postgres) PutNode(ctx context.Context, n Node) (uint64, error) {
	addrs, err := json.Marshal(n.Addrs)
	if err != nil {
		return 0, err
	}
	relayAddrs, err := json.Marshal(n.RelayAddrs)
	if err != nil {
		return 0, err
	}

	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()

	_, err = tx.ExecContext(ctx, `
		INSERT INTO teleporter_nodes (peer_id, network_uid, addrs, relay_addrs, version, last_seen)
		VALUES ($1, $2, $3, $4, $5, $6)
		ON CONFLICT (peer_id) DO UPDATE SET
			network_uid = EXCLUDED.network_uid,
			addrs = EXCLUDED.addrs,
			relay_addrs = EXCLUDED.relay_addrs,
			version = EXCLUDED.version,
			last_seen = EXCLUDED.last_seen`,
		n.PeerID, n.NetworkUID, addrs, relayAddrs, n.Version, n.LastSeen)
	if err != nil {
		return 0, fmt.Errorf("upsert node: %w", err)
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

func (p *Postgres) TouchNodeSeen(ctx context.Context, peerID string, lastSeen time.Time) error {
	res, err := p.db.ExecContext(ctx,
		`UPDATE teleporter_nodes SET last_seen = $2 WHERE peer_id = $1`,
		peerID, lastSeen)
	if err != nil {
		return fmt.Errorf("touch node seen: %w", err)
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
		SELECT peer_id, network_uid, addrs, relay_addrs, version, last_seen
		FROM teleporter_nodes WHERE peer_id = $1`, peerID)

	var (
		n            Node
		addrs, relay []byte
	)
	err := row.Scan(&n.PeerID, &n.NetworkUID, &addrs, &relay, &n.Version, &n.LastSeen)
	if errors.Is(err, sql.ErrNoRows) {
		return Node{}, ErrNotFound
	}
	if err != nil {
		return Node{}, err
	}
	if err := decodeNodeJSON(&n, addrs, relay); err != nil {
		return Node{}, err
	}
	return n, nil
}

func (p *Postgres) ListNodes(ctx context.Context) ([]Node, error) {
	rows, err := p.db.QueryContext(ctx, `
		SELECT peer_id, network_uid, addrs, relay_addrs, version, last_seen
		FROM teleporter_nodes ORDER BY peer_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []Node
	for rows.Next() {
		var (
			n            Node
			addrs, relay []byte
		)
		if err := rows.Scan(&n.PeerID, &n.NetworkUID, &addrs, &relay, &n.Version, &n.LastSeen); err != nil {
			return nil, err
		}
		if err := decodeNodeJSON(&n, addrs, relay); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

func decodeNodeJSON(n *Node, addrs, relayAddrs []byte) error {
	if err := json.Unmarshal(addrs, &n.Addrs); err != nil {
		return fmt.Errorf("decode addrs: %w", err)
	}
	if err := json.Unmarshal(relayAddrs, &n.RelayAddrs); err != nil {
		return fmt.Errorf("decode relay_addrs: %w", err)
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
	if _, err := tx.ExecContext(ctx, `UPDATE teleporter_meta SET revision = revision + 1`); err != nil {
		return fmt.Errorf("bump revision: %w", err)
	}
	return tx.Commit()
}

func (p *Postgres) Revision(ctx context.Context) (uint64, error) {
	var rev uint64
	if err := p.db.QueryRowContext(ctx, `SELECT revision FROM teleporter_meta`).Scan(&rev); err != nil {
		return 0, err
	}
	return rev, nil
}

// —— Relays ——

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

func (p *Postgres) SetRelayDisplayName(ctx context.Context, peerID, name string) error {
	res, err := p.db.ExecContext(ctx,
		`UPDATE teleporter_relays SET display_name = $2 WHERE peer_id = $1`, peerID, name)
	if err != nil {
		if constraintName(err) == "teleporter_relays_display_name_unique" {
			return ErrNameConflict
		}
		return fmt.Errorf("set relay display name: %w", err)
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
		`SELECT peer_id, addrs, region, display_name, max_reservations, last_seen FROM teleporter_relays ORDER BY peer_id`)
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
		if err := rows.Scan(&r.PeerID, &addrs, &r.Region, &r.DisplayName, &r.MaxReservations, &r.LastSeen); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(addrs, &r.Addrs); err != nil {
			return nil, fmt.Errorf("decode relay addrs: %w", err)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// —— PC client devices ——

const clientDeviceColumns = `id, user_id, peer_id, name, platform, status, created_at, last_seen_at, revoked_at`

func scanClientDevice(row scanner) (ClientDevice, error) {
	var (
		d       ClientDevice
		revoked sql.NullTime
	)
	if err := row.Scan(&d.ID, &d.UserID, &d.PeerID, &d.Name, &d.Platform, &d.Status,
		&d.CreatedAt, &d.LastSeenAt, &revoked); err != nil {
		return ClientDevice{}, err
	}
	if revoked.Valid {
		t := revoked.Time
		d.RevokedAt = &t
	}
	return d, nil
}

func (p *Postgres) CreateClientDevice(ctx context.Context, d ClientDevice) (ClientDevice, error) {
	if d.UserID == 0 || d.PeerID == "" {
		return ClientDevice{}, ErrInvalidArgument
	}
	var userID uint64
	err := p.db.QueryRowContext(ctx,
		`SELECT id FROM teleporter_users WHERE id = $1`, d.UserID).Scan(&userID)
	if errors.Is(err, sql.ErrNoRows) {
		return ClientDevice{}, ErrNotFound
	}
	if err != nil {
		return ClientDevice{}, err
	}
	// ON CONFLICT ... WHERE skips the row when it is revoked. Distinguish that
	// from a concurrent delete/insert race, and retry the upsert at most once.
	for attempt := 0; attempt < 2; attempt++ {
		row := p.db.QueryRowContext(ctx, `
			INSERT INTO teleporter_client_devices (user_id, peer_id, name, platform, status)
			VALUES ($1, $2, $3, $4, 'active')
			ON CONFLICT (user_id, peer_id) DO UPDATE
			SET name = EXCLUDED.name,
			    platform = EXCLUDED.platform,
			    last_seen_at = now()
			WHERE teleporter_client_devices.status = 'active'
			RETURNING `+clientDeviceColumns,
			d.UserID, d.PeerID, d.Name, d.Platform)
		saved, err := scanClientDevice(row)
		if err == nil {
			return saved, nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return ClientDevice{}, fmt.Errorf("upsert client device: %w", err)
		}
		var status string
		err = p.db.QueryRowContext(ctx, `
			SELECT status FROM teleporter_client_devices
			WHERE user_id = $1 AND peer_id = $2`, d.UserID, d.PeerID).Scan(&status)
		if errors.Is(err, sql.ErrNoRows) {
			// The row vanished between the upsert and the status read. Try the
			// upsert once more instead of recursing without a bound.
			continue
		}
		if err != nil {
			return ClientDevice{}, err
		}
		if status == ClientDeviceRevoked {
			return ClientDevice{}, ErrDeviceRevoked
		}
		return ClientDevice{}, ErrExists
	}
	return ClientDevice{}, fmt.Errorf("upsert client device: concurrent delete/insert race did not settle")
}

func (p *Postgres) GetClientDeviceByUserPeer(ctx context.Context, userID uint64, peerID string) (ClientDevice, error) {
	row := p.db.QueryRowContext(ctx, `
		SELECT `+clientDeviceColumns+`
		FROM teleporter_client_devices
		WHERE user_id = $1 AND peer_id = $2`, userID, peerID)
	d, err := scanClientDevice(row)
	if errors.Is(err, sql.ErrNoRows) {
		return ClientDevice{}, ErrNotFound
	}
	return d, err
}

func (p *Postgres) ListClientDevices(ctx context.Context) ([]ClientDevice, error) {
	rows, err := p.db.QueryContext(ctx,
		`SELECT `+clientDeviceColumns+` FROM teleporter_client_devices ORDER BY last_seen_at DESC, id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []ClientDevice
	for rows.Next() {
		d, err := scanClientDevice(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (p *Postgres) ListClientDevicesByUser(ctx context.Context, userID uint64) ([]ClientDevice, error) {
	rows, err := p.db.QueryContext(ctx, `
		SELECT `+clientDeviceColumns+`
		FROM teleporter_client_devices
		WHERE user_id = $1
		ORDER BY last_seen_at DESC, id DESC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ClientDevice
	for rows.Next() {
		d, err := scanClientDevice(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (p *Postgres) RevokeClientDevice(ctx context.Context, id uint64) (uint64, error) {
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()

	res, err := tx.ExecContext(ctx, `
		UPDATE teleporter_client_devices
		SET status = 'revoked', revoked_at = now()
		WHERE id = $1 AND status = 'active'`, id)
	if err != nil {
		return 0, fmt.Errorf("revoke client device: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	if n == 0 {
		return 0, ErrNotFound
	}
	var epoch uint64
	if err := tx.QueryRowContext(ctx, `
		UPDATE teleporter_meta
		SET revision = revision + 1, device_revocation_epoch = device_revocation_epoch + 1
		RETURNING device_revocation_epoch`).Scan(&epoch); err != nil {
		return 0, fmt.Errorf("bump device revocation epoch: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return epoch, nil
}

func (p *Postgres) TouchClientDevice(ctx context.Context, id uint64, at time.Time) error {
	res, err := p.db.ExecContext(ctx,
		`UPDATE teleporter_client_devices SET last_seen_at = $2 WHERE id = $1`, id, at)
	if err != nil {
		return fmt.Errorf("touch client device: %w", err)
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

func (p *Postgres) ListRevokedDeviceIDs(ctx context.Context) ([]uint64, error) {
	rows, err := p.db.QueryContext(ctx,
		`SELECT id FROM teleporter_client_devices WHERE status = 'revoked' ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []uint64
	for rows.Next() {
		var id uint64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

func (p *Postgres) RevocationEpoch(ctx context.Context) (uint64, error) {
	var epoch uint64
	if err := p.db.QueryRowContext(ctx,
		`SELECT device_revocation_epoch FROM teleporter_meta`).Scan(&epoch); err != nil {
		return 0, err
	}
	return epoch, nil
}

// —— Admission: gateway invites and known_peers ——

func (p *Postgres) CreateGatewayInvite(ctx context.Context, inv GatewayInvite, secretHash []byte) error {
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	// Lock the network row to serialize the pending-invite cap check for the same network.
	var exists bool
	err = tx.QueryRowContext(ctx,
		`SELECT TRUE FROM teleporter_networks WHERE uid = $1 FOR UPDATE`, inv.NetworkUID).Scan(&exists)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("lock invite network: %w", err)
	}
	now := time.Now().UTC()
	var pending int
	if err := tx.QueryRowContext(ctx, `
		SELECT count(*) FROM teleporter_gateway_invites
		WHERE network_uid = $1 AND expires_at > $2`, inv.NetworkUID, now).Scan(&pending); err != nil {
		return fmt.Errorf("count gateway invites: %w", err)
	}
	if pending >= MaxPendingGatewayInvitesPerNetwork {
		return ErrGatewayInviteLimit
	}
	if inv.CreatedAt.IsZero() {
		inv.CreatedAt = now
	}
	// Swallow only retryable ID conflicts; secret_hash/name unique conflicts must
	// be classified explicitly and not silently turned into ErrExists by
	// ON CONFLICT DO NOTHING (otherwise callers may retry incorrectly).
	res, err := tx.ExecContext(ctx, `
		INSERT INTO teleporter_gateway_invites
			(id, secret_hash, network_uid, created_by, display_name, expires_at, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		ON CONFLICT (id) DO NOTHING`,
		inv.ID, secretHash, inv.NetworkUID, nullUint64(inv.CreatedBy), inv.DisplayName, inv.ExpiresAt, inv.CreatedAt)
	if err != nil {
		switch constraintName(err) {
		case "teleporter_gateway_invites_display_name_unique":
			return ErrNameConflict
		case "teleporter_gateway_invites_secret_hash_key":
			return ErrExists
		}
		return fmt.Errorf("create gateway invite: %w", err)
	}
	aff, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if aff == 0 {
		return ErrExists
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit gateway invite: %w", err)
	}
	return nil
}

func (p *Postgres) ListGatewayInvites(ctx context.Context, networkUID uint64, now time.Time) ([]GatewayInvite, error) {
	rows, err := p.db.QueryContext(ctx, `
		SELECT id, network_uid, created_by, display_name, expires_at, created_at
		FROM teleporter_gateway_invites
		WHERE network_uid = $1 AND expires_at > $2
		ORDER BY created_at, id`, networkUID, now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]GatewayInvite, 0)
	for rows.Next() {
		var (
			inv       GatewayInvite
			createdBy sql.NullInt64
		)
		if err := rows.Scan(&inv.ID, &inv.NetworkUID, &createdBy, &inv.DisplayName, &inv.ExpiresAt, &inv.CreatedAt); err != nil {
			return nil, err
		}
		inv.CreatedBy = uint64OrZero(createdBy)
		out = append(out, inv)
	}
	return out, rows.Err()
}

func (p *Postgres) DeleteGatewayInvite(ctx context.Context, networkUID uint64, id string) error {
	res, err := p.db.ExecContext(ctx,
		`DELETE FROM teleporter_gateway_invites WHERE id = $1 AND network_uid = $2`, id, networkUID)
	if err != nil {
		return fmt.Errorf("delete gateway invite: %w", err)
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

func (p *Postgres) RedeemGatewayInvite(ctx context.Context, secretHash []byte, peerID string, now time.Time) (GatewayInviteRedemption, error) {
	if now.IsZero() {
		now = time.Now()
	}
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return GatewayInviteRedemption{}, err
	}
	defer tx.Rollback()

	var (
		inv       GatewayInvite
		createdBy sql.NullInt64
	)
	err = tx.QueryRowContext(ctx, `
		SELECT id, network_uid, created_by, display_name, expires_at, created_at
		FROM teleporter_gateway_invites
		WHERE secret_hash = $1
		FOR UPDATE`, secretHash).
		Scan(&inv.ID, &inv.NetworkUID, &createdBy, &inv.DisplayName, &inv.ExpiresAt, &inv.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return GatewayInviteRedemption{}, ErrNotFound
	}
	if err != nil {
		return GatewayInviteRedemption{}, fmt.Errorf("load gateway invite: %w", err)
	}
	inv.CreatedBy = uint64OrZero(createdBy)
	if !now.Before(inv.ExpiresAt) {
		return GatewayInviteRedemption{}, ErrGatewayInviteExpired
	}

	var existing uint64
	err = tx.QueryRowContext(ctx,
		`SELECT network_uid FROM teleporter_known_peers WHERE peer_id = $1`, peerID).Scan(&existing)
	switch {
	case err == nil:
		if existing == inv.NetworkUID {
			return GatewayInviteRedemption{Invite: inv, AlreadyEnrolled: true}, nil
		}
		return GatewayInviteRedemption{}, ErrPeerEnrolledElsewhere
	case !errors.Is(err, sql.ErrNoRows):
		return GatewayInviteRedemption{}, fmt.Errorf("load known peer: %w", err)
	}

	// Concurrent redemption: another invite may have just bound the same PeerID.
	// ON CONFLICT waits for the commit and returns 0, then a fresh statement reads
	// the final binding to decide success/already enrolled/cross-network rejection.
	res, err := tx.ExecContext(ctx, `
		INSERT INTO teleporter_known_peers (peer_id, network_uid, display_name, first_enrolled_at)
		VALUES ($1, $2, $3, $4)
		ON CONFLICT (peer_id) DO NOTHING`,
		peerID, inv.NetworkUID, inv.DisplayName, now.UTC())
	if err != nil {
		if constraintName(err) == "teleporter_known_peers_display_name_unique" {
			return GatewayInviteRedemption{}, ErrNameConflict
		}
		return GatewayInviteRedemption{}, fmt.Errorf("bind known peer: %w", err)
	}
	aff, err := res.RowsAffected()
	if err != nil {
		return GatewayInviteRedemption{}, err
	}
	if aff == 0 {
		var raced uint64
		err := tx.QueryRowContext(ctx,
			`SELECT network_uid FROM teleporter_known_peers WHERE peer_id = $1`, peerID).Scan(&raced)
		if errors.Is(err, sql.ErrNoRows) {
			return GatewayInviteRedemption{}, errors.New("store: known peer conflict without row")
		}
		if err != nil {
			return GatewayInviteRedemption{}, err
		}
		if raced == inv.NetworkUID {
			return GatewayInviteRedemption{Invite: inv, AlreadyEnrolled: true}, nil
		}
		return GatewayInviteRedemption{}, ErrPeerEnrolledElsewhere
	}

	res, err = tx.ExecContext(ctx,
		`DELETE FROM teleporter_gateway_invites WHERE id = $1`, inv.ID)
	if err != nil {
		return GatewayInviteRedemption{}, fmt.Errorf("consume gateway invite: %w", err)
	}
	aff, err = res.RowsAffected()
	if err != nil {
		return GatewayInviteRedemption{}, err
	}
	if aff != 1 {
		return GatewayInviteRedemption{}, errors.New("store: gateway invite vanished during redemption")
	}
	if err := tx.Commit(); err != nil {
		return GatewayInviteRedemption{}, fmt.Errorf("commit gateway invite redemption: %w", err)
	}
	return GatewayInviteRedemption{Invite: inv}, nil
}

func (p *Postgres) ExpireGatewayInvites(ctx context.Context, now time.Time) (int64, error) {
	res, err := p.db.ExecContext(ctx,
		`DELETE FROM teleporter_gateway_invites WHERE expires_at <= $1`, now)
	if err != nil {
		return 0, fmt.Errorf("expire gateway invites: %w", err)
	}
	return res.RowsAffected()
}

func (p *Postgres) PutKnownPeer(ctx context.Context, k KnownPeer) error {
	if k.FirstEnrolledAt.IsZero() {
		k.FirstEnrolledAt = time.Now()
	}
	res, err := p.db.ExecContext(ctx, `
		INSERT INTO teleporter_known_peers (peer_id, network_uid, display_name, first_enrolled_at)
		VALUES ($1, $2, $3, $4)
		ON CONFLICT (peer_id) DO UPDATE
		SET first_enrolled_at = teleporter_known_peers.first_enrolled_at,
			display_name = CASE WHEN EXCLUDED.display_name <> ''
				THEN EXCLUDED.display_name
				ELSE teleporter_known_peers.display_name END
		WHERE teleporter_known_peers.network_uid = EXCLUDED.network_uid`,
		k.PeerID, k.NetworkUID, k.DisplayName, k.FirstEnrolledAt)
	if err != nil {
		if constraintName(err) == "teleporter_known_peers_display_name_unique" {
			return ErrNameConflict
		}
		return fmt.Errorf("put known peer: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrPeerEnrolledElsewhere
	}
	return nil
}

func (p *Postgres) GetKnownPeer(ctx context.Context, peerID string) (KnownPeer, error) {
	var k KnownPeer
	err := p.db.QueryRowContext(ctx, `
		SELECT peer_id, network_uid, display_name, first_enrolled_at FROM teleporter_known_peers WHERE peer_id = $1`, peerID).
		Scan(&k.PeerID, &k.NetworkUID, &k.DisplayName, &k.FirstEnrolledAt)
	if errors.Is(err, sql.ErrNoRows) {
		return KnownPeer{}, ErrNotFound
	}
	if err != nil {
		return KnownPeer{}, err
	}
	return k, nil
}

func (p *Postgres) SetGatewayDisplayName(ctx context.Context, networkUID uint64, peerID, name string) error {
	res, err := p.db.ExecContext(ctx, `
		UPDATE teleporter_known_peers SET display_name = $3
		WHERE network_uid = $2 AND peer_id = $1`, peerID, networkUID, name)
	if err != nil {
		if constraintName(err) == "teleporter_known_peers_display_name_unique" {
			return ErrNameConflict
		}
		return fmt.Errorf("set gateway display name: %w", err)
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
		SELECT peer_id, network_uid, display_name, first_enrolled_at FROM teleporter_known_peers ORDER BY peer_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []KnownPeer
	for rows.Next() {
		var k KnownPeer
		if err := rows.Scan(&k.PeerID, &k.NetworkUID, &k.DisplayName, &k.FirstEnrolledAt); err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

// —— Relay configuration (global) ——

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
		INSERT INTO teleporter_relay_config (id, config) VALUES (1, $1)
		ON CONFLICT (id) DO UPDATE SET config = EXCLUDED.config`, cfgJSON)
	if err != nil {
		return fmt.Errorf("update relay config: %w", err)
	}
	return nil
}

// —— Users ——

const userColumns = `id, username, password_hash, role, must_change_password, disabled,
	created_at, updated_at, last_login_at`

func scanUser(row scanner) (User, error) {
	var (
		u         User
		lastLogin sql.NullTime
	)
	if err := row.Scan(&u.ID, &u.Username, &u.PasswordHash, &u.Role, &u.MustChangePassword, &u.Disabled,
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
	if u.Role == "" {
		u.Role = UserRoleUser
	}
	if !ValidUserRole(u.Role) {
		return 0, ErrInvalidArgument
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
			(username, password_hash, role, must_change_password, disabled, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		ON CONFLICT (username) DO NOTHING
		RETURNING id`,
		u.Username, u.PasswordHash, u.Role, u.MustChangePassword, u.Disabled, u.CreatedAt, u.UpdatedAt).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrExists
	}
	if err != nil {
		return 0, fmt.Errorf("create user: %w", err)
	}
	return id, nil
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

func (p *Postgres) GetUserByUsername(ctx context.Context, username string) (User, error) {
	u, err := scanUser(p.db.QueryRowContext(ctx,
		`SELECT `+userColumns+` FROM teleporter_users WHERE username = $1`, username))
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

// SetUserDisabled validates last-admin under the adminInvariantLockKey
// transaction lock and then writes, serialized with SetUserRole.
func (p *Postgres) SetUserDisabled(ctx context.Context, id uint64, disabled bool) error {
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, adminInvariantLockKey); err != nil {
		return fmt.Errorf("lock admin invariant: %w", err)
	}
	var (
		role  string
		isOff bool
	)
	err = tx.QueryRowContext(ctx,
		`SELECT role, disabled FROM teleporter_users WHERE id = $1 FOR UPDATE`, id).Scan(&role, &isOff)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if disabled && !isOff && role == UserRoleAdmin {
		var others int
		if err := tx.QueryRowContext(ctx, `
			SELECT count(*) FROM teleporter_users
			WHERE role = 'admin' AND NOT disabled AND id <> $1`, id).Scan(&others); err != nil {
			return err
		}
		if others == 0 {
			return ErrLastAdmin
		}
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE teleporter_users SET disabled = $2, updated_at = now() WHERE id = $1`, id, disabled); err != nil {
		return fmt.Errorf("set user disabled: %w", err)
	}
	return tx.Commit()
}

func (p *Postgres) SetUserMustChangePassword(ctx context.Context, id uint64, must bool) error {
	return p.updateUser(ctx, id, `must_change_password = $2`, must)
}

// SetUserRole validates last-admin under the adminInvariantLockKey transaction lock and then writes.
func (p *Postgres) SetUserRole(ctx context.Context, id uint64, role string) error {
	if !ValidUserRole(role) {
		return ErrInvalidArgument
	}
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, adminInvariantLockKey); err != nil {
		return fmt.Errorf("lock admin invariant: %w", err)
	}
	var (
		curRole string
		isOff   bool
	)
	err = tx.QueryRowContext(ctx,
		`SELECT role, disabled FROM teleporter_users WHERE id = $1 FOR UPDATE`, id).Scan(&curRole, &isOff)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if curRole == role {
		return tx.Commit()
	}
	if curRole == UserRoleAdmin && !isOff && role != UserRoleAdmin {
		var others int
		if err := tx.QueryRowContext(ctx, `
			SELECT count(*) FROM teleporter_users
			WHERE role = 'admin' AND NOT disabled AND id <> $1`, id).Scan(&others); err != nil {
			return err
		}
		if others == 0 {
			return ErrLastAdmin
		}
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE teleporter_users SET role = $2, updated_at = now() WHERE id = $1`, id, role); err != nil {
		return fmt.Errorf("set user role: %w", err)
	}
	return tx.Commit()
}

func (p *Postgres) CountEnabledAdmins(ctx context.Context) (int, error) {
	var n int
	if err := p.db.QueryRowContext(ctx,
		`SELECT count(*) FROM teleporter_users WHERE role = 'admin' AND NOT disabled`).Scan(&n); err != nil {
		return 0, err
	}
	return n, nil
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

// —— Audit (single global chain) ——

const auditSelectColumns = `
	id, at, COALESCE(actor_user_id, 0), actor, roles,
	method, action, target, detail, ip,
	COALESCE(chain_seq, 0), hash_version, prev_hash, hash`

// appendAuditTx chains one audit record serially within the caller's
// transaction: insert-if-absent chain head → SELECT ... FOR UPDATE → seq+1 →
// canonical → hash → insert row → update chain head.
func (p *Postgres) appendAuditTx(ctx context.Context, tx *sql.Tx, ev AuditEvent) (AuditEvent, error) {
	ev = normalizeAuditEvent(ev)
	ev.ChainSeq, ev.HashVersion, ev.PrevHash, ev.Hash = 0, 0, nil, nil

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO teleporter_audit_heads (id) VALUES (TRUE)
		ON CONFLICT (id) DO NOTHING`); err != nil {
		return AuditEvent{}, fmt.Errorf("ensure audit head: %w", err)
	}
	var (
		lastHash []byte
		lastSeq  sql.NullInt64
	)
	if err := tx.QueryRowContext(ctx, `
		SELECT last_hash, last_seq FROM teleporter_audit_heads
		WHERE id = TRUE FOR UPDATE`).Scan(&lastHash, &lastSeq); err != nil {
		return AuditEvent{}, fmt.Errorf("lock audit head: %w", err)
	}
	prev := normalizeHash(lastHash)
	seq := int64(1)
	if lastSeq.Valid {
		seq = lastSeq.Int64 + 1
	}
	ev.ChainSeq = seq
	ev.HashVersion = auditHashVersion
	ev.PrevHash = prev

	detailJSON, err := auditDetailJSON(ev.Detail)
	if err != nil {
		return AuditEvent{}, err
	}
	// Hash PostgreSQL's canonical jsonb text: append and verify read the same
	// column text, avoiding false positives from Go number/whitespace formatting differences.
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
			(at, actor_user_id, actor, roles, method, action, target, detail, ip,
			 prev_hash, hash, chain_seq, hash_version)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
		RETURNING id`,
		ev.At, nullUint64(ev.ActorUserID), ev.Actor,
		rolesJSON, ev.Method, ev.Action, ev.Target, detailJSON, ev.IP,
		ev.PrevHash, ev.Hash, ev.ChainSeq, ev.HashVersion).Scan(&ev.ID); err != nil {
		return AuditEvent{}, fmt.Errorf("append audit: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE teleporter_audit_heads
		SET last_hash = $1, last_seq = $2, hash_version = $3, updated_at = now()
		WHERE id = TRUE`,
		ev.Hash, ev.ChainSeq, ev.HashVersion); err != nil {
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
	ev = normalizeAuditEvent(ev)
	ev.ChainSeq, ev.HashVersion, ev.PrevHash, ev.Hash = 0, 0, nil, nil
	payload, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	if _, err := p.db.ExecContext(ctx, `
		INSERT INTO teleporter_audit_outbox (payload) VALUES ($1)`, payload); err != nil {
		return fmt.Errorf("append audit outbox: %w", err)
	}
	return nil
}

// ProcessAuditOutbox runs one transaction per row: chaining + marking processed
// commit together (so a crash neither loses nor duplicates). On failure it rolls
// back and separately increments attempts/last_error, skipping the row for the
// rest of the round. Poison rows reaching auditOutboxMaxAttempts are no longer
// selected, so later rows are not starved.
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

func (p *Postgres) VerifyAudit(ctx context.Context) ([]AuditBreak, error) {
	rows, err := p.db.QueryContext(ctx, `
		SELECT `+auditSelectColumns+`
		FROM teleporter_audit
		ORDER BY COALESCE(chain_seq, 0) ASC, id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	v := newAuditVerifier()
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
		WHERE id = TRUE`).Scan(&lastHash, &lastSeq, &version)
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
	return p.VerifyAudit(ctx)
}

// auditRangeWhere builds the WHERE clause and arguments for export range filtering ($n starts at 1).
func auditRangeWhere(f AuditRangeFilter) (string, []any) {
	args := make([]any, 0, 4)
	conds := make([]string, 0, 4)
	add := func(cond string, v any) {
		args = append(args, v)
		conds = append(conds, fmt.Sprintf(cond, len(args)))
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

func (p *Postgres) ListAudit(ctx context.Context, f AuditFilter) ([]AuditEvent, error) {
	limit := clampAuditLimit(f.Limit)
	args := make([]any, 0, 3)
	conds := make([]string, 0, 3)
	add := func(cond string, v any) {
		args = append(args, v)
		conds = append(conds, fmt.Sprintf(cond, len(args)))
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

// scanAuditChainRow scans one row and preserves detail's raw jsonb text (for hash verification).
func scanAuditChainRow(row scanner) (AuditEvent, []byte, error) {
	var (
		ev        AuditEvent
		rolesRaw  []byte
		detailRaw []byte
	)
	if err := row.Scan(&ev.ID, &ev.At, &ev.ActorUserID, &ev.Actor, &rolesRaw,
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

// constraintName returns the PostgreSQL unique-constraint name for 23505.
func constraintName(err error) string {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return pgErr.ConstraintName
	}
	return ""
}
