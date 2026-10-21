-- +goose Up
-- T4-B2：跨团队 peering。
--
-- requested_network_uid 记录"发起方网络"（请求方向）。同团队 peering 不区分
-- 方向，但为统一语义仍在创建时写入；存量行回填为 network_a_uid（同团队，
-- 无行为变化）。跨团队审批/拒绝由"非发起方网络所属团队"（目标团队）执行。
-- 发起方网络被删除时 SET NULL（peering 行本身会因 network_a/b 级联删除）。
ALTER TABLE teleporter_peerings
    ADD COLUMN requested_network_uid BIGINT
        REFERENCES teleporter_networks (uid) ON DELETE SET NULL;

UPDATE teleporter_peerings SET requested_network_uid = network_a_uid
 WHERE requested_network_uid IS NULL;

-- ON DELETE SET NULL 需要按外键列检索 peering 行；同时用于方向查询。
CREATE INDEX teleporter_peerings_requested_network
    ON teleporter_peerings (requested_network_uid)
    WHERE requested_network_uid IS NOT NULL;

-- +goose Down
DROP INDEX IF EXISTS teleporter_peerings_requested_network;
ALTER TABLE teleporter_peerings DROP COLUMN IF EXISTS requested_network_uid;
