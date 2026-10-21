-- +goose Up
-- C1 准入：enroll token 与 known_peers（身份与准入分离）。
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

-- 无兼容保留（设计决策 2026-10-15）：移除内置 default 组网及其数据。
-- 存量节点须经 enroll token 重新入网。
DELETE FROM teleporter_acl      WHERE network_id = 'default';
DELETE FROM teleporter_routes   WHERE network_id = 'default';
DELETE FROM teleporter_nodes    WHERE network_id = 'default';
DELETE FROM teleporter_networks WHERE id = 'default';

-- +goose Down
DROP TABLE teleporter_known_peers;
DROP TABLE teleporter_tokens;
INSERT INTO teleporter_networks (id, name) VALUES ('default', '默认网络')
ON CONFLICT (id) DO NOTHING;
