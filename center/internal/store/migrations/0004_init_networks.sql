-- +goose Up
CREATE TABLE overlink_networks (
    id         TEXT PRIMARY KEY,
    name       TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 存量部署（单网络）归入 default
INSERT INTO overlink_networks (id, name) VALUES ('default', '默认网络')
ON CONFLICT (id) DO NOTHING;

ALTER TABLE overlink_nodes  ADD COLUMN network_id TEXT NOT NULL DEFAULT 'default';
ALTER TABLE overlink_routes ADD COLUMN network_id TEXT NOT NULL DEFAULT 'default';
ALTER TABLE overlink_acl    ADD COLUMN network_id TEXT NOT NULL DEFAULT 'default';

-- +goose Down
ALTER TABLE overlink_acl    DROP COLUMN network_id;
ALTER TABLE overlink_routes DROP COLUMN network_id;
ALTER TABLE overlink_nodes  DROP COLUMN network_id;
DROP TABLE overlink_networks;
