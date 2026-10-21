-- +goose Up
-- T4-B1：独立 vnet placement 与同团队 peering。
--
-- vnet_placement NULL = legacy 网络（沿用网络内复用 vnet_space 语义，不可 peering）。
-- placement 全局唯一（部分唯一索引）且应用层额外校验互不重叠（索引只能阻止
-- 完全相同的 CIDR）。peering 以 (network_a_uid, network_b_uid) 规范化（a<b），
-- 状态 pending/active/rejected/revoked；网络删除级联删除 peering。

ALTER TABLE teleporter_networks ADD COLUMN vnet_placement CIDR;

CREATE UNIQUE INDEX teleporter_networks_vnet_placement
    ON teleporter_networks (vnet_placement) WHERE vnet_placement IS NOT NULL;

-- placement_locked：首次节点注册时置 true，此后 network 的 placement 不可再改。
-- 注册前先原子加锁（BeginNetworkRegistration），与 UpdateNetworkPlacement 串行化，
-- 避免分配 vnet 与改 placement 的竞态。已有节点的网络（含 legacy）一律回填锁定。
ALTER TABLE teleporter_networks ADD COLUMN placement_locked BOOL NOT NULL DEFAULT false;

UPDATE teleporter_networks n SET placement_locked = true
 WHERE EXISTS (SELECT 1 FROM teleporter_nodes nd WHERE nd.network_uid = n.uid);

CREATE TABLE teleporter_peerings (
    id             BIGSERIAL PRIMARY KEY,
    network_a_uid  BIGINT NOT NULL REFERENCES teleporter_networks (uid) ON DELETE CASCADE,
    network_b_uid  BIGINT NOT NULL REFERENCES teleporter_networks (uid) ON DELETE CASCADE,
    status         TEXT NOT NULL CHECK (status IN ('pending', 'active', 'rejected', 'revoked')),
    requested_by   BIGINT REFERENCES teleporter_users (id) ON DELETE SET NULL,
    approved_by    BIGINT REFERENCES teleporter_users (id) ON DELETE SET NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (network_a_uid < network_b_uid),
    UNIQUE (network_a_uid, network_b_uid)
);

CREATE INDEX teleporter_peerings_a_status ON teleporter_peerings (network_a_uid, status);
CREATE INDEX teleporter_peerings_b_status ON teleporter_peerings (network_b_uid, status);

-- +goose Down
DROP TABLE IF EXISTS teleporter_peerings;
DROP INDEX IF EXISTS teleporter_networks_vnet_placement;
ALTER TABLE teleporter_networks DROP COLUMN IF EXISTS placement_locked;
ALTER TABLE teleporter_networks DROP COLUMN IF EXISTS vnet_placement;
