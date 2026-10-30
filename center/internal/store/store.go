package store

import (
	"context"
	"errors"
	"time"
)

// Network is a network: the resource-isolation unit in a single-tenant
// deployment. A gateway belongs to exactly one network, and networks cannot
// discover or route to each other. UID is the internal unique identifier (all
// internal references use UID); ID (slug) is globally unique and used for
// URL/API addressing. OwnerUserID is the creator (network owner).
type Network struct {
	UID         uint64    `json:"-"` // internal identifier; never exposed in API responses
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	OwnerUserID uint64    `json:"owner_user_id"`
	CreatedAt   time.Time `json:"created_at"`
}

// NetworkMember is a read-only member of a network: they can view network
// resources but cannot write. Role is derived at the HTTP layer from the
// (global user role, network owner) pair; the member table stores no role.
type NetworkMember struct {
	NetworkUID uint64    `json:"network_uid"`
	UserID     uint64    `json:"user_id"`
	AddedBy    uint64    `json:"added_by,omitempty"`
	AddedAt    time.Time `json:"added_at"`
	// Username is a denormalized field populated on read (for list display); it is not written.
	Username string `json:"username,omitempty"`
}

// RelayConfig is the relay service configuration (the center is authoritative;
// relays no longer report their own region/quota).
type RelayConfig struct {
	Region             string `json:"region"`
	MaxReservations    uint32 `json:"max_reservations"`
	CircuitDurationSec uint32 `json:"circuit_duration_sec"`
	CircuitDataBytes   uint64 `json:"circuit_data_bytes"`
}

func SystemDefaultRelayConfig() RelayConfig {
	return RelayConfig{
		Region:             "default",
		MaxReservations:    4096,
		CircuitDurationSec: 0,
		CircuitDataBytes:   0,
	}
}

type Node struct {
	PeerID     string    `json:"peer_id"`
	NetworkUID uint64    `json:"network_uid"`
	Addrs      []string  `json:"addrs"`
	RelayAddrs []string  `json:"relay_addrs"`
	Version    string    `json:"version"`
	LastSeen   time.Time `json:"last_seen"`
}

// Relay is the registration record for a relay node. DisplayName is the
// center-managed name; empty means unnamed.
type Relay struct {
	PeerID          string    `json:"peer_id"`
	Addrs           []string  `json:"addrs"`
	Region          string    `json:"region"`
	DisplayName     string    `json:"display_name,omitempty"`
	MaxReservations uint32    `json:"max_reservations"`
	LastSeen        time.Time `json:"last_seen"`
}

// GatewayInvite is a one-time invite for a gateway's first enrollment. The
// plaintext is returned only once at creation; the server stores only the
// sha256. The invite is deleted on successful redemption; no used_by/history is
// retained.
type GatewayInvite struct {
	ID          string
	NetworkUID  uint64
	CreatedBy   uint64
	DisplayName string
	ExpiresAt   time.Time
	CreatedAt   time.Time
}

// GatewayInviteRedemption is the result of redeeming an invite. AlreadyEnrolled
// means the PeerID is already bound to the same network and the invite was not
// consumed.
type GatewayInviteRedemption struct {
	Invite          GatewayInvite
	AlreadyEnrolled bool
}

const (
	// GatewayInviteTTL is the fixed lifetime of a gateway invite.
	GatewayInviteTTL = 30 * time.Minute
	// MaxPendingGatewayInvitesPerNetwork is the per-network cap on pending invites.
	MaxPendingGatewayInvitesPerNetwork = 20
)

// KnownPeer is the "previously enrolled" credential: on first enrollment the
// center binds identity and ownership; deletion revokes it (re-enrollment
// requires a new invite). It does not expire with leases.
type KnownPeer struct {
	PeerID          string    `json:"peer_id"`
	NetworkUID      uint64    `json:"network_uid"`
	DisplayName     string    `json:"display_name,omitempty"`
	FirstEnrolledAt time.Time `json:"first_enrolled_at"`
}

// ClientDevice is a PC client device (bound first with username/password, then
// renewed with the device key). Once status=revoked, the center rejects overlay
// authentication for that device; the revocation epoch is delivered with the auth
// snapshot.
const (
	ClientDeviceActive  = "active"
	ClientDeviceRevoked = "revoked"
)

type ClientDevice struct {
	ID         uint64     `json:"id"`
	UserID     uint64     `json:"user_id"`
	PeerID     string     `json:"peer_id"`
	Name       string     `json:"name"`
	Platform   string     `json:"platform"`
	Status     string     `json:"status"`
	CreatedAt  time.Time  `json:"created_at"`
	LastSeenAt time.Time  `json:"last_seen_at"`
	RevokedAt  *time.Time `json:"revoked_at,omitempty"`
}

// —— Users ——

// Global user roles: admin is a system administrator, user is a regular user
// (can create networks and become an owner).
const (
	UserRoleAdmin = "admin"
	UserRoleUser  = "user"
)

// ValidUserRole reports whether role is a valid global user role.
func ValidUserRole(role string) bool {
	return role == UserRoleAdmin || role == UserRoleUser
}

type User struct {
	ID                 uint64    `json:"id"`
	Username           string    `json:"username"`
	PasswordHash       string    `json:"-"`
	Role               string    `json:"role"`
	MustChangePassword bool      `json:"must_change_password"`
	Disabled           bool      `json:"disabled"`
	CreatedAt          time.Time `json:"created_at"`
	UpdatedAt          time.Time `json:"updated_at"`
	LastLoginAt        time.Time `json:"last_login_at"`
}

// AuditEvent is an append-only audit record. A single-tenant deployment has just
// one global hash chain; ID is assigned by the store (monotonically increasing)
// and used for pagination. ChainSeq/HashVersion/PrevHash/Hash are chain fields;
// HashVersion=2 is the only format in this version; audit history was reset in
// migration 0017.
type AuditEvent struct {
	ID          uint64         `json:"id"`
	At          time.Time      `json:"at"`
	ActorUserID uint64         `json:"actor_user_id,omitempty"`
	Actor       string         `json:"actor"`
	Roles       []string       `json:"roles"`
	Method      string         `json:"method"`
	Action      string         `json:"action"`
	Target      string         `json:"target"`
	Detail      map[string]any `json:"detail,omitempty"`
	IP          string         `json:"ip"`

	ChainSeq    int64  `json:"chain_seq,omitempty"`
	HashVersion int    `json:"hash_version"`
	PrevHash    []byte `json:"prev_hash,omitempty"`
	Hash        []byte `json:"hash,omitempty"`
}

// AuditBreak is one break/inconsistency found by global hash-chain verification
// (RowID=0 means the chain tail/head is missing).
type AuditBreak struct {
	RowID  uint64 `json:"row_id,omitempty"`
	Seq    int64  `json:"seq"`
	Kind   string `json:"kind"`
	Detail string `json:"detail,omitempty"`
}

// Kind values for AuditBreak.
const (
	AuditBreakMissingSeq  = "missing_seq"
	AuditBreakPrevHash    = "prev_hash_mismatch"
	AuditBreakHash        = "hash_mismatch"
	AuditBreakHead        = "head_mismatch"
	AuditBreakHashVersion = "unsupported_hash_version"
)

// AuditRangeFilter is the range query condition for exports: zero From/To means
// unbounded; AfterID is the ascending-id streaming pagination cursor.
type AuditRangeFilter struct {
	From    time.Time
	To      time.Time
	AfterID uint64
	Limit   int
}

// AuditFilter is the global audit query condition (zero-value fields are not applied).
type AuditFilter struct {
	Actor    string
	Action   string
	Limit    int
	BeforeID uint64
}

var ErrNotFound = errors.New("store: not found")

// ErrExists indicates the target (such as a network slug, username, or network
// member) already exists.
var ErrExists = errors.New("store: already exists")

// ErrGatewayInviteExpired means the invite has expired; ErrGatewayInviteLimit
// means the network's pending invites have reached the cap;
// ErrPeerEnrolledElsewhere means the PeerID is already bound to another network
// and may not be silently rebound.
var (
	ErrGatewayInviteExpired  = errors.New("store: gateway invite expired")
	ErrGatewayInviteLimit    = errors.New("store: gateway invite limit reached")
	ErrPeerEnrolledElsewhere = errors.New("store: peer already enrolled in another network")
)

// ErrInvalidArgument means a required field is missing or a value is invalid.
var ErrInvalidArgument = errors.New("store: invalid argument")

// ErrNameConflict means the center-managed readable name is already taken within
// its scope.
var ErrNameConflict = errors.New("store: display name already in use")

// ErrUserDisabled means the target user is disabled (e.g. cannot become a network member).
var ErrUserDisabled = errors.New("store: user is disabled")

// ErrLastAdmin means the operation would remove the last enabled system
// administrator. Counting and writing happen in the same transaction/lock
// (last-admin invariant).
var ErrLastAdmin = errors.New("store: last enabled admin cannot be removed")

// ErrDeviceRevoked means the device is revoked and cannot be rebound or renewed.
var ErrDeviceRevoked = errors.New("store: client device revoked")

// Audit query pagination: limit defaults to 100, hard cap 500 (to bound a single fetch).
const (
	defaultAuditLimit = 100
	maxAuditLimit     = 500
)

// Audit range export pagination: default batch 500, cap 1000; the outbox
// distributor processes 100 per round by default. auditOutboxMaxAttempts is the
// maximum attempts for an outbox row: after the cap no automatic retries occur
// (so a poison row cannot permanently consume the per-round budget and starve
// later rows); the row stays pending with last_error holding the final error,
// requiring manual inspection to fix the payload or reset attempts.
const (
	defaultAuditRangeLimit  = 500
	maxAuditRangeLimit      = 1000
	defaultAuditOutboxBatch = 100
	auditOutboxMaxAttempts  = 20
)

func clampAuditLimit(limit int) int {
	if limit <= 0 {
		return defaultAuditLimit
	}
	if limit > maxAuditLimit {
		return maxAuditLimit
	}
	return limit
}

type Store interface {
	// —— Networks ——
	// CreateNetwork creates a network: OwnerUserID is required and the user must
	// exist; ID must be globally unique, duplicates return ErrExists; UID is
	// assigned by the store.
	CreateNetwork(ctx context.Context, n Network) error
	GetNetworkByUID(ctx context.Context, uid uint64) (Network, error)
	// GetNetworkByID locates a network by its globally unique slug.
	GetNetworkByID(ctx context.Context, id string) (Network, error)
	// ListNetworksForUser returns networks the user owns or was added to as a
	// read-only member (ascending UID). The full admin view is provided by
	// ListNetworks.
	ListNetworksForUser(ctx context.Context, userID uint64) ([]Network, error)
	// ListNetworks returns all networks (for startup validation/admin API).
	ListNetworks(ctx context.Context) ([]Network, error)
	// DeleteNetwork deletes a network by UID, cascades cleanup of associated
	// records, and bumps revision.
	DeleteNetwork(ctx context.Context, uid uint64) error

	// —— Network read-only members ——

	// ListNetworkMembers returns network members (ascending user_id, including usernames).
	ListNetworkMembers(ctx context.Context, networkUID uint64) ([]NetworkMember, error)
	GetNetworkMember(ctx context.Context, networkUID, userID uint64) (NetworkMember, error)
	// AddNetworkMember adds an existing, enabled user as a read-only member;
	// addedBy=0 means system. User missing → ErrNotFound; disabled →
	// ErrUserDisabled; already a member → ErrExists; network missing →
	// ErrNotFound.
	AddNetworkMember(ctx context.Context, networkUID, userID, addedBy uint64) error
	// RemoveNetworkMember removes a member; missing → ErrNotFound.
	RemoveNetworkMember(ctx context.Context, networkUID, userID uint64) error

	// GetRelayConfig returns the center's relay configuration (falls back to the
	// system default when unset).
	GetRelayConfig(ctx context.Context) (RelayConfig, error)
	// UpdateRelayConfig writes the administrator configuration.
	UpdateRelayConfig(ctx context.Context, cfg RelayConfig) error

	// PutNode writes/replaces a node record and bumps revision, returning the new revision.
	PutNode(ctx context.Context, n Node) (uint64, error)
	// TouchNodeSeen updates only LastSeen for an already-enrolled node. The
	// overlay protocol uses it as a liveness keepalive.
	TouchNodeSeen(ctx context.Context, peerID string, lastSeen time.Time) error
	// ExpireNodes removes nodes with LastSeen earlier than before, returning the
	// removed PeerIDs (ascending); bumps revision when anything is deleted.
	ExpireNodes(ctx context.Context, before time.Time) ([]string, error)
	GetNode(ctx context.Context, peerID string) (Node, error)
	ListNodes(ctx context.Context) ([]Node, error)
	// DeleteNode deletes a node record and bumps revision; missing returns ErrNotFound.
	DeleteNode(ctx context.Context, peerID string) error
	Revision(ctx context.Context) (uint64, error)

	// SaveOverlayState overwrites the saved overlay controller snapshot
	// (gateway mapping/VIP/bindings/revision).
	SaveOverlayState(ctx context.Context, revision uint64, state []byte) error
	// LoadOverlayState reads the snapshot; missing returns ErrNotFound.
	LoadOverlayState(ctx context.Context) (uint64, []byte, error)

	// PutRelay writes/replaces a relay registration (re-registering renews it;
	// relays do not participate in revision). An existing center-managed name is
	// not overwritten by registration reports.
	PutRelay(ctx context.Context, r Relay) error
	// SetRelayDisplayName sets/clears a relay's readable name; globally unique
	// (case-insensitive). Relay missing → ErrNotFound; name conflict →
	// ErrNameConflict.
	SetRelayDisplayName(ctx context.Context, peerID, name string) error
	// ExpireRelays removes relays with LastSeen earlier than before, returning PeerIDs (ascending).
	ExpireRelays(ctx context.Context, before time.Time) ([]string, error)
	ListRelays(ctx context.Context) ([]Relay, error)

	// —— Admission (gateway invites and known_peers) ——

	// CreateGatewayInvite writes a one-time invite; secretHash is the sha256 of
	// the plaintext invite. When the network's pending (unexpired) invites reach
	// the cap → ErrGatewayInviteLimit.
	CreateGatewayInvite(ctx context.Context, inv GatewayInvite, secretHash []byte) error
	// ListGatewayInvites returns the network's unexpired invites (ascending
	// created_at, id), without hashes/plaintext.
	ListGatewayInvites(ctx context.Context, networkUID uint64, now time.Time) ([]GatewayInvite, error)
	// DeleteGatewayInvite deletes an invite under the network; missing/cross-network → ErrNotFound.
	DeleteGatewayInvite(ctx context.Context, networkUID uint64, id string) error
	// RedeemGatewayInvite atomically validates the invite, binds known_peers, and
	// deletes the invite. Unknown/already redeemed → ErrNotFound; expired →
	// ErrGatewayInviteExpired; PeerID bound to another network →
	// ErrPeerEnrolledElsewhere (invite kept). Already bound to the same network →
	// AlreadyEnrolled=true (invite kept).
	RedeemGatewayInvite(ctx context.Context, secretHash []byte, peerID string, now time.Time) (GatewayInviteRedemption, error)
	// ExpireGatewayInvites deletes invites with expires_at <= now, returning the number of rows deleted.
	ExpireGatewayInvites(ctx context.Context, now time.Time) (int64, error)

	// PutKnownPeer records a "previously enrolled" binding (idempotent; preserves
	// the first enrollment time). PeerID bound to another network →
	// ErrPeerEnrolledElsewhere, the original binding is left unmodified.
	PutKnownPeer(ctx context.Context, k KnownPeer) error
	GetKnownPeer(ctx context.Context, peerID string) (KnownPeer, error)
	// SetGatewayDisplayName sets/clears a gateway's readable name; unique within
	// the network (case-insensitive). Gateway missing → ErrNotFound; name conflict
	// → ErrNameConflict.
	SetGatewayDisplayName(ctx context.Context, networkUID uint64, peerID, name string) error
	// DeleteKnownPeer revokes the binding (re-enrollment requires a new invite); missing → ErrNotFound.
	DeleteKnownPeer(ctx context.Context, peerID string) error
	ListKnownPeers(ctx context.Context) ([]KnownPeer, error)

	// —— PC client devices ——

	// CreateClientDevice creates or refreshes the (user_id, peer_id) row.
	// The same peer id may be enrolled by different users, but a revoked row
	// cannot be revived (ErrDeviceRevoked).
	CreateClientDevice(ctx context.Context, d ClientDevice) (ClientDevice, error)
	GetClientDeviceByUserPeer(ctx context.Context, userID uint64, peerID string) (ClientDevice, error)
	ListClientDevices(ctx context.Context) ([]ClientDevice, error)
	ListClientDevicesByUser(ctx context.Context, userID uint64) ([]ClientDevice, error)
	// RevokeClientDevice revokes the device and returns the new revocation epoch;
	// missing/already revoked → ErrNotFound.
	RevokeClientDevice(ctx context.Context, id uint64) (uint64, error)
	TouchClientDevice(ctx context.Context, id uint64, at time.Time) error
	// ListRevokedDeviceIDs returns all revoked device IDs (ascending).
	ListRevokedDeviceIDs(ctx context.Context) ([]uint64, error)
	// RevocationEpoch returns the device revocation epoch (incremented on each revocation).
	RevocationEpoch(ctx context.Context) (uint64, error)

	// —— Users (global identity) ——

	// CreateUser creates a user and assigns an ID; a duplicate username returns
	// ErrExists. An empty Role defaults to user; an invalid role returns
	// ErrInvalidArgument.
	CreateUser(ctx context.Context, u User) (uint64, error)
	GetUserByID(ctx context.Context, id uint64) (User, error)
	// GetUserByUsername looks up a user by exact username for login.
	GetUserByUsername(ctx context.Context, username string) (User, error)
	SetUserPasswordHash(ctx context.Context, id uint64, hash string) error
	// SetUserDisabled enables/disables a user. When disabling an enabled admin
	// that is the last enabled admin → ErrLastAdmin (counting and writing are
	// atomic).
	SetUserDisabled(ctx context.Context, id uint64, disabled bool) error
	SetUserMustChangePassword(ctx context.Context, id uint64, must bool) error
	// SetUserRole changes the global role (admin|user). When demoting an enabled
	// admin to user and it is the last enabled admin → ErrLastAdmin (counting and
	// writing are atomic).
	SetUserRole(ctx context.Context, id uint64, role string) error
	// CountEnabledAdmins returns the number of users with role=admin that are not disabled.
	CountEnabledAdmins(ctx context.Context) (int, error)
	ListUsers(ctx context.Context) ([]User, error)
	TouchUserLogin(ctx context.Context, id uint64, at time.Time) error

	// AppendAudit appends an audit record transactionally to the global chain:
	// lock the chain head → chain_seq+1 → hash=sha256(prev||canonical(event)) →
	// insert → update the chain head (commit). Failures must not block business
	// operations; the caller records them.
	AppendAudit(ctx context.Context, ev AuditEvent) error
	// AppendAuditOutbox persists a "pending chain" event (critical operations):
	// the payload is stored as JSON; the distributor (ProcessAuditOutbox) chains
	// events serially and marks them processed. Idempotency is guaranteed because
	// processed_at shares the transaction with chaining.
	AppendAuditOutbox(ctx context.Context, ev AuditEvent) error
	// ProcessAuditOutbox takes up to limit pending events, chains each within a
	// transaction and marks it processed; on failure the row's attempts is
	// incremented, last_error is recorded, and it stays pending. Rows whose
	// attempts reach auditOutboxMaxAttempts are no longer selected (so a poison
	// row cannot starve later events). Returns the number successfully processed
	// this round; on error returns the processed count and the first error.
	ProcessAuditOutbox(ctx context.Context, limit int) (int, error)
	// VerifyAudit recomputes the global chain: a missing chain_seq, prev_hash
	// mismatches, hash mismatches, and a chain head inconsistent with the last row
	// all return break points.
	VerifyAudit(ctx context.Context) ([]AuditBreak, error)
	// VerifyAll is an alias for VerifyAudit (single-chain deployments no longer distinguish scope).
	VerifyAll(ctx context.Context) ([]AuditBreak, error)
	// ListAuditRange returns audit events in range by ascending id; AfterID is the
	// streaming export cursor. limit defaults to 500, cap 1000.
	ListAuditRange(ctx context.Context, f AuditRangeFilter) ([]AuditEvent, error)
	// CountAuditRange counts audit rows in range, scanning at most limit+1 rows: a
	// return value > limit means extra rows exist (used by exports to decide
	// whether to truncate before streaming). limit<=0 uses
	// defaultAuditRangeLimit.
	CountAuditRange(ctx context.Context, f AuditRangeFilter, limit int) (int, error)
	// ListAudit returns global audit events (actor/action filter) by descending
	// id; limit defaults to 100, cap 500; when beforeID>0 only records with
	// id<beforeID are returned.
	ListAudit(ctx context.Context, f AuditFilter) ([]AuditEvent, error)

	Close() error
}
