-- +goose Up
-- T1: users + teams (tenants) baseline; internal network references switch to network_uid.
--
-- Key points:
--   * Each team has exactly one owner: a partial unique index enforces "at most one",
--     while "at least one" is enforced by application transactions (store layer).
--   * Existing networks are folded into a system-created "default team" (created only when existing networks are present).
--   * Internal references in the six network child tables switch from network_id (slug) to network_uid (BIGINT).
--     If existing data has orphan network_id values (the network no longer exists), backfill followed by SET NOT NULL /
--     foreign keys will fail and abort the migration: clean up these orphan rows first (the release stays fail-closed).
--   * Dropping teleporter_vnet_segments is **irreversible**: back up before release;
--     existing node vnets are kept as-is (JSONB) and need no reassignment.
--   * teleporter_meta.admin_password_hash is kept for first-start bootstrap; it is cleared
--     after bootstrap and the column is dropped in a later migration (T2).

CREATE TABLE teleporter_users (
    id                   BIGSERIAL PRIMARY KEY,
    username             TEXT NOT NULL UNIQUE,
    email                TEXT,                       -- stored lowercase; NULL = not set
    display_name         TEXT NOT NULL DEFAULT '',
    password_hash        TEXT NOT NULL DEFAULT '',   -- empty = OIDC-only login
    email_verified       BOOLEAN NOT NULL DEFAULT FALSE,
    must_change_password BOOLEAN NOT NULL DEFAULT FALSE,
    totp_enabled         BOOLEAN NOT NULL DEFAULT FALSE,
    totp_secret          TEXT NOT NULL DEFAULT '',
    disabled             BOOLEAN NOT NULL DEFAULT FALSE,
    created_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_login_at        TIMESTAMPTZ
);

-- Email uniqueness is enforced on the lowercase value (NULL does not participate in unique conflicts)
CREATE UNIQUE INDEX teleporter_users_email_lower ON teleporter_users (lower(email));

CREATE TABLE teleporter_user_tokens (
    id         BIGSERIAL PRIMARY KEY,
    user_id    BIGINT NOT NULL REFERENCES teleporter_users (id) ON DELETE CASCADE,
    kind       TEXT NOT NULL CHECK (kind IN ('verify_email', 'reset_password')),
    token_hash BYTEA NOT NULL UNIQUE,
    expires_at TIMESTAMPTZ NOT NULL,
    used_at    TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX teleporter_user_tokens_user_kind ON teleporter_user_tokens (user_id, kind);

CREATE TABLE teleporter_teams (
    id         BIGSERIAL PRIMARY KEY,
    slug       TEXT NOT NULL UNIQUE,
    name       TEXT NOT NULL DEFAULT '',
    kind       TEXT NOT NULL DEFAULT 'org' CHECK (kind IN ('personal', 'org')),
    created_by BIGINT REFERENCES teleporter_users (id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE teleporter_team_members (
    team_id   BIGINT NOT NULL REFERENCES teleporter_teams (id) ON DELETE CASCADE,
    user_id   BIGINT NOT NULL REFERENCES teleporter_users (id) ON DELETE CASCADE,
    role      TEXT NOT NULL CHECK (role IN ('owner', 'admin', 'operator', 'viewer')),
    joined_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (team_id, user_id)
);

-- At most one owner (at least one is enforced by application transactions)
CREATE UNIQUE INDEX teleporter_team_one_owner
    ON teleporter_team_members (team_id) WHERE role = 'owner';
CREATE INDEX teleporter_team_members_user ON teleporter_team_members (user_id);

CREATE TABLE teleporter_team_invites (
    id         BIGSERIAL PRIMARY KEY,
    team_id    BIGINT NOT NULL REFERENCES teleporter_teams (id) ON DELETE CASCADE,
    token_hash BYTEA NOT NULL UNIQUE,
    role       TEXT NOT NULL CHECK (role IN ('admin', 'operator', 'viewer')), -- invites cannot grant owner
    uses_left  INTEGER NOT NULL DEFAULT 1 CHECK (uses_left >= 0),
    expires_at TIMESTAMPTZ NOT NULL,
    created_by BIGINT REFERENCES teleporter_users (id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX teleporter_team_invites_team ON teleporter_team_invites (team_id);

CREATE TABLE teleporter_api_tokens (
    id           BIGSERIAL PRIMARY KEY,
    user_id      BIGINT NOT NULL REFERENCES teleporter_users (id) ON DELETE CASCADE,
    team_id      BIGINT NOT NULL REFERENCES teleporter_teams (id) ON DELETE CASCADE,
    name         TEXT NOT NULL DEFAULT '',
    token_hash   BYTEA NOT NULL UNIQUE,
    expires_at   TIMESTAMPTZ,
    last_used_at TIMESTAMPTZ,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX teleporter_api_tokens_user_team ON teleporter_api_tokens (user_id, team_id);

-- Audit rows are retained without a team FK (kept after team deletion)
CREATE TABLE teleporter_audit (
    id            BIGSERIAL PRIMARY KEY,
    at            TIMESTAMPTZ NOT NULL DEFAULT now(),
    team_id       BIGINT,                             -- NULL = account-level event
    actor_user_id BIGINT,
    actor         TEXT NOT NULL DEFAULT '',
    roles         JSONB NOT NULL DEFAULT '[]'::jsonb,
    method        TEXT NOT NULL DEFAULT '',
    action        TEXT NOT NULL DEFAULT '',
    target        TEXT NOT NULL DEFAULT '',
    detail        JSONB NOT NULL DEFAULT '{}'::jsonb,
    ip            TEXT NOT NULL DEFAULT ''
);

CREATE INDEX teleporter_audit_team_at ON teleporter_audit (team_id, at DESC);

-- -- Existing networks join the default team (no team is created if no networks exist) --
INSERT INTO teleporter_teams (slug, name, kind)
SELECT 'default', '默认团队', 'org'
WHERE EXISTS (SELECT 1 FROM teleporter_networks);

ALTER TABLE teleporter_networks ADD COLUMN uid BIGSERIAL;
ALTER TABLE teleporter_networks ADD COLUMN team_id BIGINT;
UPDATE teleporter_networks
SET team_id = (SELECT id FROM teleporter_teams WHERE slug = 'default');
ALTER TABLE teleporter_networks ALTER COLUMN team_id SET NOT NULL;
ALTER TABLE teleporter_networks
    ADD CONSTRAINT teleporter_networks_team_id_fkey
    FOREIGN KEY (team_id) REFERENCES teleporter_teams (id) ON DELETE RESTRICT;

-- Primary key switches from slug to surrogate key uid; slug is unique within a team
ALTER TABLE teleporter_networks DROP CONSTRAINT teleporter_networks_pkey;
ALTER TABLE teleporter_networks ADD PRIMARY KEY (uid);
ALTER TABLE teleporter_networks
    ADD CONSTRAINT teleporter_networks_team_id_id_key UNIQUE (team_id, id);
CREATE INDEX teleporter_networks_team_id ON teleporter_networks (team_id);

-- -- Clean up historical orphan rows --
-- The old DeleteNetwork may have left rows whose network_id points to a deleted network;
-- these rows cannot be backfilled for network_uid/NOT NULL/FK, so deleting them first prevents an aborted migration (fail-closed).
DELETE FROM teleporter_nodes       WHERE network_id NOT IN (SELECT id FROM teleporter_networks);
DELETE FROM teleporter_routes      WHERE network_id NOT IN (SELECT id FROM teleporter_networks);
DELETE FROM teleporter_acl         WHERE network_id NOT IN (SELECT id FROM teleporter_networks);
DELETE FROM teleporter_tokens      WHERE network_id NOT IN (SELECT id FROM teleporter_networks);
DELETE FROM teleporter_known_peers WHERE network_id NOT IN (SELECT id FROM teleporter_networks);
DELETE FROM teleporter_node_config WHERE network_id NOT IN (SELECT id FROM teleporter_networks);

-- -- Six network child tables: network_id(slug) -> network_uid(BIGINT) --

ALTER TABLE teleporter_nodes ADD COLUMN network_uid BIGINT;
UPDATE teleporter_nodes t SET network_uid = n.uid
FROM teleporter_networks n WHERE n.id = t.network_id;
ALTER TABLE teleporter_nodes ALTER COLUMN network_uid SET NOT NULL;
ALTER TABLE teleporter_nodes DROP COLUMN network_id;
ALTER TABLE teleporter_nodes
    ADD CONSTRAINT teleporter_nodes_network_uid_fkey
    FOREIGN KEY (network_uid) REFERENCES teleporter_networks (uid) ON DELETE CASCADE;
CREATE INDEX teleporter_nodes_network_uid ON teleporter_nodes (network_uid);

-- Route unique constraint changes from global vnet_cidr to (network_uid, vnet_cidr):
-- different networks may reuse the same virtual segment.
ALTER TABLE teleporter_routes ADD COLUMN network_uid BIGINT;
UPDATE teleporter_routes t SET network_uid = n.uid
FROM teleporter_networks n WHERE n.id = t.network_id;
ALTER TABLE teleporter_routes ALTER COLUMN network_uid SET NOT NULL;
ALTER TABLE teleporter_routes DROP CONSTRAINT teleporter_routes_pkey;
ALTER TABLE teleporter_routes DROP COLUMN network_id;
ALTER TABLE teleporter_routes
    ADD CONSTRAINT teleporter_routes_pkey PRIMARY KEY (network_uid, vnet_cidr);
ALTER TABLE teleporter_routes
    ADD CONSTRAINT teleporter_routes_network_uid_fkey
    FOREIGN KEY (network_uid) REFERENCES teleporter_networks (uid) ON DELETE CASCADE;
CREATE INDEX teleporter_routes_network_uid ON teleporter_routes (network_uid);

ALTER TABLE teleporter_acl ADD COLUMN network_uid BIGINT;
UPDATE teleporter_acl t SET network_uid = n.uid
FROM teleporter_networks n WHERE n.id = t.network_id;
ALTER TABLE teleporter_acl ALTER COLUMN network_uid SET NOT NULL;
ALTER TABLE teleporter_acl DROP COLUMN network_id;
ALTER TABLE teleporter_acl
    ADD CONSTRAINT teleporter_acl_network_uid_fkey
    FOREIGN KEY (network_uid) REFERENCES teleporter_networks (uid) ON DELETE CASCADE;
CREATE INDEX teleporter_acl_network_uid ON teleporter_acl (network_uid);

ALTER TABLE teleporter_tokens ADD COLUMN network_uid BIGINT;
UPDATE teleporter_tokens t SET network_uid = n.uid
FROM teleporter_networks n WHERE n.id = t.network_id;
ALTER TABLE teleporter_tokens ALTER COLUMN network_uid SET NOT NULL;
ALTER TABLE teleporter_tokens DROP COLUMN network_id;
ALTER TABLE teleporter_tokens
    ADD CONSTRAINT teleporter_tokens_network_uid_fkey
    FOREIGN KEY (network_uid) REFERENCES teleporter_networks (uid) ON DELETE CASCADE;
CREATE INDEX teleporter_tokens_network_uid ON teleporter_tokens (network_uid);

-- enroll token creator; NULL for existing rows (displayed as "unknown")
ALTER TABLE teleporter_tokens ADD COLUMN created_by BIGINT
    REFERENCES teleporter_users (id) ON DELETE SET NULL;
CREATE INDEX teleporter_tokens_created_by ON teleporter_tokens (created_by);

ALTER TABLE teleporter_known_peers ADD COLUMN network_uid BIGINT;
UPDATE teleporter_known_peers t SET network_uid = n.uid
FROM teleporter_networks n WHERE n.id = t.network_id;
ALTER TABLE teleporter_known_peers ALTER COLUMN network_uid SET NOT NULL;
ALTER TABLE teleporter_known_peers DROP COLUMN network_id;
ALTER TABLE teleporter_known_peers
    ADD CONSTRAINT teleporter_known_peers_network_uid_fkey
    FOREIGN KEY (network_uid) REFERENCES teleporter_networks (uid) ON DELETE CASCADE;
CREATE INDEX teleporter_known_peers_network_uid ON teleporter_known_peers (network_uid);

ALTER TABLE teleporter_node_config ADD COLUMN network_uid BIGINT;
UPDATE teleporter_node_config t SET network_uid = n.uid
FROM teleporter_networks n WHERE n.id = t.network_id;
ALTER TABLE teleporter_node_config ALTER COLUMN network_uid SET NOT NULL;
ALTER TABLE teleporter_node_config DROP COLUMN network_id;
ALTER TABLE teleporter_node_config
    ADD CONSTRAINT teleporter_node_config_network_uid_fkey
    FOREIGN KEY (network_uid) REFERENCES teleporter_networks (uid) ON DELETE CASCADE;
CREATE INDEX teleporter_node_config_network_uid ON teleporter_node_config (network_uid);

-- Global pool segmentation/network segment planning is retired (irreversible; back up before release).
-- Existing node vnets are kept as-is and need no reassignment.
DROP TABLE teleporter_vnet_segments;

-- +goose Down
-- Note: 0010 is irreversible (teleporter_vnet_segments was dropped; segment data cannot be recovered).
-- Down restores only the schema on a best-effort basis; if cross-team duplicate slugs or reused virtual segments exist,
-- restoring the old primary keys (networks.id / routes.vnet_cidr) will fail.
--
-- Explicitly drop the foreign keys/indexes/primary keys added by 0010 before dropping columns: although Postgres
-- drops dependent indexes/constraints automatically with DROP COLUMN, the routes composite primary key includes network_uid
-- and must be removed first to safely re-add the (vnet_cidr) primary key; explicit IF EXISTS keeps Down re-entrant.

ALTER TABLE teleporter_node_config DROP CONSTRAINT IF EXISTS teleporter_node_config_network_uid_fkey;
DROP INDEX IF EXISTS teleporter_node_config_network_uid;
ALTER TABLE teleporter_known_peers DROP CONSTRAINT IF EXISTS teleporter_known_peers_network_uid_fkey;
DROP INDEX IF EXISTS teleporter_known_peers_network_uid;
ALTER TABLE teleporter_tokens DROP CONSTRAINT IF EXISTS teleporter_tokens_network_uid_fkey;
DROP INDEX IF EXISTS teleporter_tokens_network_uid;
ALTER TABLE teleporter_tokens DROP CONSTRAINT IF EXISTS teleporter_tokens_created_by_fkey;
DROP INDEX IF EXISTS teleporter_tokens_created_by;
ALTER TABLE teleporter_acl DROP CONSTRAINT IF EXISTS teleporter_acl_network_uid_fkey;
DROP INDEX IF EXISTS teleporter_acl_network_uid;
ALTER TABLE teleporter_routes DROP CONSTRAINT IF EXISTS teleporter_routes_pkey;
ALTER TABLE teleporter_routes DROP CONSTRAINT IF EXISTS teleporter_routes_network_uid_fkey;
DROP INDEX IF EXISTS teleporter_routes_network_uid;
ALTER TABLE teleporter_nodes DROP CONSTRAINT IF EXISTS teleporter_nodes_network_uid_fkey;
DROP INDEX IF EXISTS teleporter_nodes_network_uid;
ALTER TABLE teleporter_networks DROP CONSTRAINT IF EXISTS teleporter_networks_team_id_fkey;
ALTER TABLE teleporter_networks DROP CONSTRAINT IF EXISTS teleporter_networks_team_id_id_key;
DROP INDEX IF EXISTS teleporter_networks_team_id;

-- Restore network_id on the six child tables (uid -> current network slug)
ALTER TABLE teleporter_node_config ADD COLUMN network_id TEXT;
UPDATE teleporter_node_config t SET network_id = n.id
FROM teleporter_networks n WHERE n.uid = t.network_uid;
ALTER TABLE teleporter_node_config ALTER COLUMN network_id SET NOT NULL;
ALTER TABLE teleporter_node_config DROP COLUMN network_uid;

ALTER TABLE teleporter_known_peers ADD COLUMN network_id TEXT;
UPDATE teleporter_known_peers t SET network_id = n.id
FROM teleporter_networks n WHERE n.uid = t.network_uid;
ALTER TABLE teleporter_known_peers ALTER COLUMN network_id SET NOT NULL;
ALTER TABLE teleporter_known_peers DROP COLUMN network_uid;

ALTER TABLE teleporter_tokens DROP COLUMN created_by;
ALTER TABLE teleporter_tokens ADD COLUMN network_id TEXT;
UPDATE teleporter_tokens t SET network_id = n.id
FROM teleporter_networks n WHERE n.uid = t.network_uid;
ALTER TABLE teleporter_tokens ALTER COLUMN network_id SET NOT NULL;
ALTER TABLE teleporter_tokens DROP COLUMN network_uid;

ALTER TABLE teleporter_acl ADD COLUMN network_id TEXT;
UPDATE teleporter_acl t SET network_id = n.id
FROM teleporter_networks n WHERE n.uid = t.network_uid;
ALTER TABLE teleporter_acl ALTER COLUMN network_id SET NOT NULL;
ALTER TABLE teleporter_acl DROP COLUMN network_uid;

ALTER TABLE teleporter_routes ADD COLUMN network_id TEXT;
UPDATE teleporter_routes t SET network_id = n.id
FROM teleporter_networks n WHERE n.uid = t.network_uid;
ALTER TABLE teleporter_routes ALTER COLUMN network_id SET NOT NULL;
ALTER TABLE teleporter_routes DROP COLUMN network_uid;
ALTER TABLE teleporter_routes ADD PRIMARY KEY (vnet_cidr);

ALTER TABLE teleporter_nodes ADD COLUMN network_id TEXT;
UPDATE teleporter_nodes t SET network_id = n.id
FROM teleporter_networks n WHERE n.uid = t.network_uid;
ALTER TABLE teleporter_nodes ALTER COLUMN network_id SET NOT NULL;
ALTER TABLE teleporter_nodes DROP COLUMN network_uid;

-- Restore the old networks primary key
ALTER TABLE teleporter_networks DROP CONSTRAINT IF EXISTS teleporter_networks_pkey;
ALTER TABLE teleporter_networks ADD PRIMARY KEY (id);
ALTER TABLE teleporter_networks DROP COLUMN team_id;
ALTER TABLE teleporter_networks DROP COLUMN uid;

DROP TABLE IF EXISTS teleporter_audit;
DROP TABLE IF EXISTS teleporter_api_tokens;
DROP TABLE IF EXISTS teleporter_team_invites;
DROP TABLE IF EXISTS teleporter_team_members;
DROP TABLE IF EXISTS teleporter_teams;
DROP TABLE IF EXISTS teleporter_user_tokens;
DROP TABLE IF EXISTS teleporter_users;

-- Segment data is lost: restore only the empty table schema (0008)
CREATE TABLE teleporter_vnet_segments (
    id         BIGSERIAL PRIMARY KEY,
    cidr       TEXT NOT NULL,
    parent_id  BIGINT REFERENCES teleporter_vnet_segments (id),
    owner_type TEXT NOT NULL,
    owner_id   TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (owner_type, owner_id)
);
