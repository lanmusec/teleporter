-- +goose Up
-- 0018_proxy_mode：代理接入模式（破坏性；升级前必须 pg_dump 备份）。
--
-- 数据映射：
--   1. nodes.reachable_subnets -> nodes.egress_cidrs（网关可出口 CIDR）。
--   2. 网络默认配置与节点覆盖中的 reachable_subnets -> egress_cidrs；
--      删除 tun_mtu/mss_clamp/datapath_enabled，补充代理资源参数。
--   3. 删除 teleporter_routes、teleporter_nodes.vnets 与旧 teleporter_acl
--      （源/目标虚拟段模型不可转换，需按目标型规则重建）。
--   4. 新增 client_devices、proxy_acl 与设备撤销 epoch。
--
-- Down 迁移明确不支持：路由、旧 ACL、虚拟段数据已在 Up 中删除，必须从迁移前
-- 备份恢复。

-- —— 1. 节点：虚拟段与 TUN 语义移除，改为代理出口能力 ——
ALTER TABLE teleporter_nodes RENAME COLUMN reachable_subnets TO egress_cidrs;
ALTER TABLE teleporter_nodes DROP COLUMN IF EXISTS vnets;
ALTER TABLE teleporter_nodes ADD COLUMN proxy_enabled BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE teleporter_nodes ADD COLUMN proxy_protocol TEXT NOT NULL DEFAULT '';

-- —— 2. 网络默认配置与节点覆盖：JSON 字段迁移 ——
UPDATE teleporter_networks
SET default_config =
    (default_config - 'reachable_subnets' - 'tun_mtu' - 'mss_clamp' - 'datapath_enabled')
    || jsonb_build_object(
        'egress_cidrs',
        CASE WHEN jsonb_typeof(default_config->'reachable_subnets') = 'array'
             THEN default_config->'reachable_subnets'
             ELSE '[]'::jsonb
        END,
        'renew_interval_sec', COALESCE(default_config->'renew_interval_sec', '20'::jsonb),
        'proxy_max_streams', 256,
        'proxy_idle_timeout_sec', 300,
        'proxy_udp_enabled', TRUE,
        'region', COALESCE(default_config->'region', '""'::jsonb),
        'max_reservations', COALESCE(default_config->'max_reservations', '4096'::jsonb),
        'circuit_duration_sec', COALESCE(default_config->'circuit_duration_sec', '120'::jsonb),
        'circuit_data_bytes', COALESCE(default_config->'circuit_data_bytes', '134217728'::jsonb)
    )
WHERE default_config <> '{}'::jsonb;

UPDATE teleporter_networks
SET default_config = '{"egress_cidrs":[],"renew_interval_sec":20,"proxy_max_streams":256,"proxy_idle_timeout_sec":300,"proxy_udp_enabled":true,"region":"","max_reservations":4096,"circuit_duration_sec":120,"circuit_data_bytes":134217728}'
WHERE default_config = '{}'::jsonb;

UPDATE teleporter_node_config
SET config =
    (config - 'reachable_subnets' - 'tun_mtu' - 'mss_clamp' - 'datapath_enabled')
    || CASE
           WHEN jsonb_typeof(config->'reachable_subnets') = 'array'
                AND jsonb_array_length(config->'reachable_subnets') > 0
           THEN jsonb_build_object('egress_cidrs', config->'reachable_subnets')
           ELSE '{}'::jsonb
       END
WHERE config <> '{}'::jsonb;

-- —— 3. 设备撤销 epoch（设备级，不随网络删除）——
ALTER TABLE teleporter_meta ADD COLUMN device_revocation_epoch BIGINT NOT NULL DEFAULT 0;

-- —— 4. 客户端设备 ——
CREATE TABLE teleporter_client_devices (
    id           BIGSERIAL PRIMARY KEY,
    user_id      BIGINT NOT NULL REFERENCES teleporter_users (id) ON DELETE CASCADE,
    peer_id      TEXT NOT NULL,
    name         TEXT NOT NULL DEFAULT '',
    platform     TEXT NOT NULL DEFAULT '',
    status       TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'revoked')),
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    revoked_at   TIMESTAMPTZ,
    UNIQUE (user_id, peer_id)
);

CREATE INDEX teleporter_client_devices_user ON teleporter_client_devices (user_id);
CREATE INDEX teleporter_client_devices_revoked
    ON teleporter_client_devices (id) WHERE status = 'revoked';

-- —— 5. 目标型代理 ACL（默认拒绝）——
CREATE TABLE teleporter_proxy_acl (
    id          BIGSERIAL PRIMARY KEY,
    network_uid BIGINT NOT NULL REFERENCES teleporter_networks (uid) ON DELETE CASCADE,
    dest_cidr   CIDR NOT NULL,
    protocol    TEXT NOT NULL CHECK (protocol IN ('tcp', 'udp')),
    ports       TEXT NOT NULL DEFAULT '',
    enabled     BOOLEAN NOT NULL DEFAULT TRUE
);

CREATE INDEX teleporter_proxy_acl_network ON teleporter_proxy_acl (network_uid);

-- —— 6. 删除 TUN/虚拟段数据面表 ——
DROP TABLE IF EXISTS teleporter_routes;
DROP TABLE IF EXISTS teleporter_acl;

-- +goose Down
-- 0018 是破坏性迁移：路由、旧 ACL 与虚拟段配置已删除，无法通过结构回滚恢复。
-- +goose StatementBegin
DO $$
BEGIN
    RAISE EXCEPTION '0018_proxy_mode is destructive and cannot be rolled back; restore the pre-migration backup';
END $$;
-- +goose StatementEnd
