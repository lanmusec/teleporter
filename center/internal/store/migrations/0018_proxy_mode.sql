-- +goose Up
-- 0018_proxy_mode: proxy access mode (destructive; pg_dump before upgrading).
--
-- Data mapping:
--   1. nodes.reachable_subnets -> nodes.egress_cidrs (CIDRs a gateway can egress to).
--   2. reachable_subnets -> egress_cidrs in network defaults and node overrides;
--      drop tun_mtu/mss_clamp/datapath_enabled and add proxy resource parameters.
--   3. Drop teleporter_routes, teleporter_nodes.vnets, and the old teleporter_acl
--      (the source/destination virtual-segment model cannot be converted; rebuild as target-based rules).
--   4. Add client_devices and the device revocation epoch.
--
-- Down migration is explicitly unsupported: routes, old ACLs, and virtual-segment data were deleted in Up and must be
-- restored from a pre-migration backup.

-- -- 1. Nodes: remove virtual-segment and TUN semantics in favor of proxy egress capability --
ALTER TABLE teleporter_nodes RENAME COLUMN reachable_subnets TO egress_cidrs;
ALTER TABLE teleporter_nodes DROP COLUMN IF EXISTS vnets;
ALTER TABLE teleporter_nodes ADD COLUMN proxy_enabled BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE teleporter_nodes ADD COLUMN proxy_protocol TEXT NOT NULL DEFAULT '';

-- -- 2. Network defaults and node overrides: JSON field migration --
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

-- -- 3. Device revocation epoch (device-level; survives network deletion) --
ALTER TABLE teleporter_meta ADD COLUMN device_revocation_epoch BIGINT NOT NULL DEFAULT 0;

-- -- 4. Client devices --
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

-- -- 5. Drop TUN/virtual-segment data-plane tables --
DROP TABLE IF EXISTS teleporter_routes;
DROP TABLE IF EXISTS teleporter_acl;

-- +goose Down
-- 0018 is a destructive migration: routes, old ACLs, and virtual-segment config were deleted and cannot be recovered by rolling back the schema.
-- +goose StatementBegin
DO $$
BEGIN
    RAISE EXCEPTION '0018_proxy_mode is destructive and cannot be rolled back; restore the pre-migration backup';
END $$;
-- +goose StatementEnd
