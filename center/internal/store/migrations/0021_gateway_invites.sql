-- +goose Up
-- Gateway onboarding narrows from multi-purpose enroll tokens to one-time per-network invites:
--   * the server stores only the sha256 of the invite plaintext and deletes it on successful redemption;
--   * invites bind known_peers and network_uid and are removed by the network cascade;
--   * all old teleporter_tokens are invalidated and removed (unused tokens cannot be recovered).
CREATE TABLE teleporter_gateway_invites (
    id          TEXT PRIMARY KEY,
    secret_hash BYTEA NOT NULL UNIQUE,
    network_uid BIGINT NOT NULL
                REFERENCES teleporter_networks (uid) ON DELETE CASCADE,
    created_by  BIGINT
                REFERENCES teleporter_users (id) ON DELETE SET NULL,
    expires_at  TIMESTAMPTZ NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX teleporter_gateway_invites_network_uid
    ON teleporter_gateway_invites (network_uid);
CREATE INDEX teleporter_gateway_invites_expires_at
    ON teleporter_gateway_invites (expires_at);

DROP TABLE teleporter_tokens;

-- +goose Down
-- Recreate an empty table only for rollback with old binaries; old token hashes are irreversible, so plaintext cannot be recovered.
DROP TABLE teleporter_gateway_invites;

CREATE TABLE teleporter_tokens (
    id          TEXT PRIMARY KEY,
    token_hash  BYTEA NOT NULL UNIQUE,
    expires_at  TIMESTAMPTZ NOT NULL,
    uses_left   INTEGER NOT NULL,
    used_by     JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    network_uid BIGINT NOT NULL
                REFERENCES teleporter_networks (uid) ON DELETE CASCADE,
    created_by  BIGINT
                REFERENCES teleporter_users (id) ON DELETE SET NULL
);

CREATE INDEX teleporter_tokens_network_uid ON teleporter_tokens (network_uid);
CREATE INDEX teleporter_tokens_created_by ON teleporter_tokens (created_by);
