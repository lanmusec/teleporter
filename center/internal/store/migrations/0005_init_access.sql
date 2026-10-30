-- +goose Up
-- C1 admission: enroll tokens and known_peers (identity separate from admission).
CREATE TABLE teleporter_tokens (
    id          TEXT PRIMARY KEY,
    token_hash  BYTEA NOT NULL UNIQUE,
    network_id  TEXT NOT NULL,
    expires_at  TIMESTAMPTZ NOT NULL,
    uses_left   INTEGER NOT NULL,
    used_by     JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE teleporter_known_peers (
    peer_id           TEXT PRIMARY KEY,
    network_id        TEXT NOT NULL,
    first_enrolled_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- No compatibility retention (design decision 2026-10-15): remove the built-in default network and its data.
-- Existing nodes must rejoin via an enroll token.
DELETE FROM teleporter_acl      WHERE network_id = 'default';
DELETE FROM teleporter_routes   WHERE network_id = 'default';
DELETE FROM teleporter_nodes    WHERE network_id = 'default';
DELETE FROM teleporter_networks WHERE id = 'default';

-- +goose Down
DROP TABLE teleporter_known_peers;
DROP TABLE teleporter_tokens;
INSERT INTO teleporter_networks (id, name) VALUES ('default', '默认网络')
ON CONFLICT (id) DO NOTHING;
