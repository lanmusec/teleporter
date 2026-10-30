-- +goose Up
-- 0017_single_tenant: single-tenant private deployment model (destructive; pg_dump before upgrading).
--
-- Product consolidation: remove teams/invites/platform admins/API Tokens/OIDC/recovery codes/email/MFA/peering/
-- vnet placement. Multi-user is retained: users.role in {admin,user}; any logged-in user can
-- create a network and become its owner; the owner can add existing users as read-only members.
--
-- Data mapping (irreversible):
--   1. Global network slug conflicts: keep the smallest uid, rename the rest to left(slug,23)-uid.
--   2. Former team owner -> role='admin'; if there is still no admin, promote the user with the smallest id.
--   3. Fill networks.owner_user_id with the bootstrap admin: prefer the default team owner,
--      then the lowest-id enabled admin/enabled user (finally fall back to any admin/user);
--      the migration fails explicitly when networks exist but no users do, requiring a backup restore.
--   4. Former non-owner team members -> read-only members of all that team's networks (except network owners).
--   5. Drop old team/invite/API Token/platform/OIDC/MFA/peering tables, columns, and indexes.
--   6. Audit tables are dropped/recreated: the old per-(scope, team_id) chain history is not retained;
--      a single global chain with hash_version=2 starts fresh (old history exists only in backups).
--      teleporter_audit / _heads / _outbox are all empty tables.
--
-- Down migration is explicitly unsupported: the schema can be rebuilt, but team/member/old audit data cannot be recovered
-- and must be restored from a pre-migration backup.

-- -- 1. Audit: rebuild as a single global v2 chain (old history discarded) --
DROP TABLE IF EXISTS teleporter_audit_outbox;
DROP TABLE IF EXISTS teleporter_audit_heads;
DROP TABLE IF EXISTS teleporter_audit;

CREATE TABLE teleporter_audit (
    id            BIGSERIAL PRIMARY KEY,
    at            TIMESTAMPTZ NOT NULL DEFAULT now(),
    actor_user_id BIGINT,
    actor         TEXT NOT NULL DEFAULT '',
    roles         JSONB NOT NULL DEFAULT '[]'::jsonb,
    method        TEXT NOT NULL DEFAULT '',
    action        TEXT NOT NULL DEFAULT '',
    target        TEXT NOT NULL DEFAULT '',
    detail        JSONB NOT NULL DEFAULT '{}'::jsonb,
    ip            TEXT NOT NULL DEFAULT '',
    prev_hash     BYTEA,
    hash          BYTEA,
    chain_seq     BIGINT,
    hash_version  INT NOT NULL DEFAULT 2
);

CREATE INDEX teleporter_audit_at ON teleporter_audit (at DESC);
CREATE INDEX teleporter_audit_chain_seq
    ON teleporter_audit (chain_seq) WHERE chain_seq IS NOT NULL;

CREATE TABLE teleporter_audit_heads (
    id           BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (id),
    last_hash    BYTEA,
    last_seq     BIGINT,
    hash_version INT,
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE teleporter_audit_outbox (
    id           BIGSERIAL PRIMARY KEY,
    payload      JSONB  NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    processed_at TIMESTAMPTZ,
    attempts     INT    NOT NULL DEFAULT 0,
    last_error   TEXT   NOT NULL DEFAULT ''
);

CREATE INDEX teleporter_audit_outbox_pending
    ON teleporter_audit_outbox (id)
    WHERE processed_at IS NULL;

-- -- 2. Global user roles: former team owner -> admin; ensure at least one admin --
ALTER TABLE teleporter_users ADD COLUMN role TEXT NOT NULL DEFAULT 'user';

UPDATE teleporter_users u
SET role = 'admin'
WHERE EXISTS (
    SELECT 1 FROM teleporter_team_members m
    WHERE m.user_id = u.id AND m.role = 'owner'
);

UPDATE teleporter_users
SET role = 'admin'
WHERE id = (SELECT id FROM teleporter_users ORDER BY id LIMIT 1)
  AND NOT EXISTS (SELECT 1 FROM teleporter_users WHERE role = 'admin');

ALTER TABLE teleporter_users
    ADD CONSTRAINT teleporter_users_role_check CHECK (role IN ('admin', 'user'));

-- -- 3. Deduplicate network slugs: keep the smallest uid, rename the rest to left(slug,23)-uid --
-- Loop to handle secondary conflicts (a renamed slug can collide again); globally unique uid guarantees convergence.
-- +goose StatementBegin
DO $$
DECLARE
    dup_uid BIGINT;
BEGIN
    FOR i IN 1..1000 LOOP
        SELECT uid INTO dup_uid FROM (
            SELECT uid, row_number() OVER (PARTITION BY id ORDER BY uid) AS rn
            FROM teleporter_networks
        ) ranked
        WHERE rn > 1
        ORDER BY uid
        LIMIT 1;
        EXIT WHEN dup_uid IS NULL;
        UPDATE teleporter_networks
        SET id = left(id, 23) || '-' || uid
        WHERE uid = dup_uid;
        dup_uid := NULL;
    END LOOP;

    IF EXISTS (
        SELECT 1 FROM (
            SELECT id, row_number() OVER (PARTITION BY id ORDER BY uid) AS rn
            FROM teleporter_networks
        ) ranked WHERE rn > 1
    ) THEN
        RAISE EXCEPTION '0017_single_tenant: could not make network slugs globally unique';
    END IF;
END $$;
-- +goose StatementEnd

-- -- 4. Network owner (global slug uniqueness is enforced by the UNIQUE constraint below) --
ALTER TABLE teleporter_networks ADD COLUMN owner_user_id BIGINT;

-- +goose StatementBegin
DO $$
DECLARE
    bootstrap BIGINT;
BEGIN
    IF EXISTS (SELECT 1 FROM teleporter_networks)
       AND NOT EXISTS (SELECT 1 FROM teleporter_users) THEN
        RAISE EXCEPTION '0017_single_tenant: networks exist but no users; restore the pre-migration backup and create an admin first';
    END IF;

    -- Prefer the default team owner.
    SELECT m.user_id INTO bootstrap
    FROM teleporter_team_members m
    JOIN teleporter_teams t ON t.id = m.team_id
    WHERE t.slug = 'default' AND m.role = 'owner'
    ORDER BY m.user_id
    LIMIT 1;

    IF bootstrap IS NULL THEN
        SELECT id INTO bootstrap FROM teleporter_users
        WHERE role = 'admin' AND NOT disabled ORDER BY id LIMIT 1;
    END IF;
    IF bootstrap IS NULL THEN
        SELECT id INTO bootstrap FROM teleporter_users
        WHERE NOT disabled ORDER BY id LIMIT 1;
    END IF;
    IF bootstrap IS NULL THEN
        SELECT id INTO bootstrap FROM teleporter_users
        WHERE role = 'admin' ORDER BY id LIMIT 1;
    END IF;
    IF bootstrap IS NULL THEN
        SELECT id INTO bootstrap FROM teleporter_users ORDER BY id LIMIT 1;
    END IF;

    IF bootstrap IS NOT NULL THEN
        UPDATE teleporter_networks SET owner_user_id = bootstrap WHERE owner_user_id IS NULL;
    END IF;

    IF EXISTS (SELECT 1 FROM teleporter_networks WHERE owner_user_id IS NULL) THEN
        RAISE EXCEPTION '0017_single_tenant: unable to assign an owner to existing networks; restore the pre-migration backup';
    END IF;
END $$;
-- +goose StatementEnd

ALTER TABLE teleporter_networks ALTER COLUMN owner_user_id SET NOT NULL;
ALTER TABLE teleporter_networks
    ADD CONSTRAINT teleporter_networks_owner_user_id_fkey
    FOREIGN KEY (owner_user_id) REFERENCES teleporter_users (id) ON DELETE RESTRICT;
CREATE INDEX teleporter_networks_owner_user_id ON teleporter_networks (owner_user_id);

-- -- 5. Read-only network members: map former non-owner team members (excluding owners) --
CREATE TABLE teleporter_network_members (
    network_uid BIGINT NOT NULL REFERENCES teleporter_networks (uid) ON DELETE CASCADE,
    user_id     BIGINT NOT NULL REFERENCES teleporter_users (id) ON DELETE CASCADE,
    added_by    BIGINT REFERENCES teleporter_users (id) ON DELETE SET NULL,
    added_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (network_uid, user_id)
);

CREATE INDEX teleporter_network_members_user ON teleporter_network_members (user_id);

INSERT INTO teleporter_network_members (network_uid, user_id, added_by, added_at)
SELECT n.uid, m.user_id, n.owner_user_id, m.joined_at
FROM teleporter_networks n
JOIN teleporter_team_members m ON m.team_id = n.team_id
WHERE m.role <> 'owner'
  AND m.user_id <> n.owner_user_id
ON CONFLICT DO NOTHING;

-- -- 6. Drop the team/placement structure on networks; slugs become globally unique --
ALTER TABLE teleporter_networks DROP CONSTRAINT IF EXISTS teleporter_networks_team_id_id_key;
ALTER TABLE teleporter_networks DROP CONSTRAINT IF EXISTS teleporter_networks_team_id_fkey;
DROP INDEX IF EXISTS teleporter_networks_team_id;
ALTER TABLE teleporter_networks DROP COLUMN IF EXISTS team_id;
DROP INDEX IF EXISTS teleporter_networks_vnet_placement;
ALTER TABLE teleporter_networks DROP COLUMN IF EXISTS vnet_placement;
ALTER TABLE teleporter_networks DROP COLUMN IF EXISTS placement_locked;
ALTER TABLE teleporter_networks ADD CONSTRAINT teleporter_networks_id_key UNIQUE (id);

-- -- 7. Users: drop email/MFA columns (drop the email unique index first) --
DROP INDEX IF EXISTS teleporter_users_email_lower;
ALTER TABLE teleporter_users
    DROP COLUMN IF EXISTS email,
    DROP COLUMN IF EXISTS display_name,
    DROP COLUMN IF EXISTS email_verified,
    DROP COLUMN IF EXISTS totp_enabled,
    DROP COLUMN IF EXISTS totp_secret;

-- -- 8. Relay config no longer has a source column (deployment seed/platform override semantics removed) --
ALTER TABLE teleporter_relay_config DROP COLUMN IF EXISTS source;

-- -- 9. Drop old team/invite/machine credential/identity/recovery-code/peering tables --
DROP TABLE IF EXISTS teleporter_peerings;
DROP TABLE IF EXISTS teleporter_team_invites;
DROP TABLE IF EXISTS teleporter_api_tokens;
DROP TABLE IF EXISTS teleporter_platform_admins;
DROP TABLE IF EXISTS teleporter_user_tokens;
DROP TABLE IF EXISTS teleporter_user_recovery_codes;
DROP TABLE IF EXISTS teleporter_user_identities;
DROP TABLE IF EXISTS teleporter_team_members;
DROP TABLE IF EXISTS teleporter_teams;

-- +goose Down
-- 0017 is a destructive migration: team/member/invite/API Token/OIDC/MFA/peering/placement
-- data and the old audit chain were deleted in Up and cannot be recovered by rolling back the schema.
-- +goose StatementBegin
DO $$
BEGIN
    RAISE EXCEPTION '0017_single_tenant is destructive and cannot be rolled back; restore the pre-migration backup';
END $$;
-- +goose StatementEnd
