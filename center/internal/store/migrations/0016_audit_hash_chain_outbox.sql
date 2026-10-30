-- +goose Up
-- T4-D: audit hash chain, chain heads, and a reliable outbox.
--
-- Chains are split by (scope, scope_id): team uses team_id, account/platform use 0.
-- Existing rows get hash_version=0 (legacy): history is not fabricated, hash/prev_hash/chain_seq
-- stay NULL, and verification/export mark them as legacy.
-- hash = sha256(prev_hash || canonical(event)), where canonical is defined by hash_version;
-- currently only version 1 is implemented.
--
-- Critical operations first write teleporter_audit_outbox (a durable intent after business success), and a dispatcher appends
-- them to the chain serially; non-critical events append to the chain directly on a best-effort basis.

ALTER TABLE teleporter_audit
    ADD COLUMN prev_hash BYTEA,
    ADD COLUMN hash BYTEA,
    ADD COLUMN chain_seq BIGINT;

-- Add hash_version in two steps to mark existing rows explicitly as legacy (without a default there is no way
-- to distinguish existing from new rows; add a nullable column and backfill 0, then set the default and NOT NULL).
ALTER TABLE teleporter_audit ADD COLUMN hash_version INT;
UPDATE teleporter_audit SET hash_version = 0;
ALTER TABLE teleporter_audit ALTER COLUMN hash_version SET DEFAULT 1;
ALTER TABLE teleporter_audit ALTER COLUMN hash_version SET NOT NULL;

CREATE TABLE teleporter_audit_heads (
    scope        TEXT   NOT NULL,
    scope_id     BIGINT NOT NULL DEFAULT 0,
    last_hash    BYTEA,
    last_seq     BIGINT,
    hash_version INT,
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (scope, scope_id)
);

CREATE TABLE teleporter_audit_outbox (
    id           BIGSERIAL PRIMARY KEY,
    scope        TEXT   NOT NULL,
    scope_id     BIGINT NOT NULL DEFAULT 0,
    payload      JSONB  NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    processed_at TIMESTAMPTZ,
    attempts     INT    NOT NULL DEFAULT 0,
    last_error   TEXT   NOT NULL DEFAULT ''
);

-- The dispatcher takes pending rows in id order; the partial index avoids scanning processed history.
CREATE INDEX teleporter_audit_outbox_pending
    ON teleporter_audit_outbox (id)
    WHERE processed_at IS NULL;

-- Chain verification scans chained rows in (scope, team_id, chain_seq) order; team_id is
-- NULL for account/platform (scope_id=0).
CREATE INDEX teleporter_audit_chain_seq
    ON teleporter_audit (scope, team_id, chain_seq)
    WHERE chain_seq IS NOT NULL;

-- Export streams rows in ascending id order and can filter by scope/team + at.
CREATE INDEX teleporter_audit_scope_team_at
    ON teleporter_audit (scope, team_id, at);

-- +goose Down
DROP INDEX IF EXISTS teleporter_audit_scope_team_at;
DROP INDEX IF EXISTS teleporter_audit_chain_seq;
DROP TABLE IF EXISTS teleporter_audit_outbox;
DROP TABLE IF EXISTS teleporter_audit_heads;
ALTER TABLE teleporter_audit
    DROP COLUMN IF EXISTS hash_version,
    DROP COLUMN IF EXISTS chain_seq,
    DROP COLUMN IF EXISTS hash,
    DROP COLUMN IF EXISTS prev_hash;
