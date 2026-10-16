-- +goose Up
-- C2 配置下发：网络默认配置 + 节点覆盖 + 中继配置（中心权威）。
ALTER TABLE overlink_networks ADD COLUMN default_config JSONB NOT NULL DEFAULT '{}'::jsonb;
ALTER TABLE overlink_networks ADD COLUMN config_revision BIGINT NOT NULL DEFAULT 0;

-- 存量网络补系统默认种子（与 store.SystemDefaultConfig 的取值快照一致）
UPDATE overlink_networks
SET default_config = '{"reachable_subnets":null,"renew_interval_sec":20,"tun_mtu":1350,"mss_clamp":true,"datapath_enabled":true,"region":"","max_reservations":4096,"circuit_duration_sec":120,"circuit_data_bytes":134217728}'
WHERE default_config = '{}'::jsonb;

CREATE TABLE overlink_node_config (
    peer_id         TEXT PRIMARY KEY,
    network_id      TEXT NOT NULL,
    config          JSONB NOT NULL DEFAULT '{}'::jsonb,
    config_revision BIGINT NOT NULL DEFAULT 0
);

CREATE TABLE overlink_relay_config (
    id     INTEGER PRIMARY KEY CHECK (id = 1),
    config JSONB NOT NULL
);

INSERT INTO overlink_relay_config (id, config)
VALUES (1, '{"region":"default","max_reservations":4096,"circuit_duration_sec":120,"circuit_data_bytes":134217728}')
ON CONFLICT (id) DO NOTHING;

-- +goose Down
DROP TABLE overlink_relay_config;
DROP TABLE overlink_node_config;
ALTER TABLE overlink_networks DROP COLUMN config_revision;
ALTER TABLE overlink_networks DROP COLUMN default_config;
