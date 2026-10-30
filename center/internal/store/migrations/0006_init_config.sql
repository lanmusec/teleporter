-- +goose Up
-- C2 config delivery: network defaults + node overrides + relay config (center is authoritative).
ALTER TABLE teleporter_networks ADD COLUMN default_config JSONB NOT NULL DEFAULT '{}'::jsonb;
ALTER TABLE teleporter_networks ADD COLUMN config_revision BIGINT NOT NULL DEFAULT 0;

-- Seed existing networks with system defaults (matching the store.SystemDefaultConfig value snapshot)
UPDATE teleporter_networks
SET default_config = '{"reachable_subnets":null,"renew_interval_sec":20,"tun_mtu":1350,"mss_clamp":true,"datapath_enabled":true,"region":"","max_reservations":4096,"circuit_duration_sec":120,"circuit_data_bytes":134217728}'
WHERE default_config = '{}'::jsonb;

CREATE TABLE teleporter_node_config (
    peer_id         TEXT PRIMARY KEY,
    network_id      TEXT NOT NULL,
    config          JSONB NOT NULL DEFAULT '{}'::jsonb,
    config_revision BIGINT NOT NULL DEFAULT 0
);

CREATE TABLE teleporter_relay_config (
    id     INTEGER PRIMARY KEY CHECK (id = 1),
    config JSONB NOT NULL
);

INSERT INTO teleporter_relay_config (id, config)
VALUES (1, '{"region":"default","max_reservations":4096,"circuit_duration_sec":120,"circuit_data_bytes":134217728}')
ON CONFLICT (id) DO NOTHING;

-- +goose Down
DROP TABLE teleporter_relay_config;
DROP TABLE teleporter_node_config;
ALTER TABLE teleporter_networks DROP COLUMN config_revision;
ALTER TABLE teleporter_networks DROP COLUMN default_config;
