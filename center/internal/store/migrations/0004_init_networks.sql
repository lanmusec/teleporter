-- +goose Up
CREATE TABLE teleporter_networks (
    id         TEXT PRIMARY KEY,
    name       TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Existing deployments (single network) are folded into default
INSERT INTO teleporter_networks (id, name) VALUES ('default', '默认网络')
ON CONFLICT (id) DO NOTHING;

ALTER TABLE teleporter_nodes  ADD COLUMN network_id TEXT NOT NULL DEFAULT 'default';
ALTER TABLE teleporter_routes ADD COLUMN network_id TEXT NOT NULL DEFAULT 'default';
ALTER TABLE teleporter_acl    ADD COLUMN network_id TEXT NOT NULL DEFAULT 'default';

-- +goose Down
ALTER TABLE teleporter_acl    DROP COLUMN network_id;
ALTER TABLE teleporter_routes DROP COLUMN network_id;
ALTER TABLE teleporter_nodes  DROP COLUMN network_id;
DROP TABLE teleporter_networks;
