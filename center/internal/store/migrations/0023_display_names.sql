-- +goose Up
-- 中心托管的中继/网关可读名称。名称只用于展示，不参与路由或授权：
--   * 中继名称全局唯一（忽略大小写）；
--   * 网关名称在所属网络内唯一（忽略大小写）；
--   * 空字符串表示未命名，由 API/控制台使用 region + 短 PeerID 回退。
ALTER TABLE teleporter_relays
    ADD COLUMN display_name TEXT NOT NULL DEFAULT '';
CREATE UNIQUE INDEX teleporter_relays_display_name_unique
    ON teleporter_relays (lower(display_name))
    WHERE display_name <> '';

ALTER TABLE teleporter_gateway_invites
    ADD COLUMN display_name TEXT NOT NULL DEFAULT '';
CREATE UNIQUE INDEX teleporter_gateway_invites_display_name_unique
    ON teleporter_gateway_invites (network_uid, lower(display_name))
    WHERE display_name <> '';

ALTER TABLE teleporter_known_peers
    ADD COLUMN display_name TEXT NOT NULL DEFAULT '';
CREATE UNIQUE INDEX teleporter_known_peers_display_name_unique
    ON teleporter_known_peers (network_uid, lower(display_name))
    WHERE display_name <> '';

-- +goose Down
DROP INDEX teleporter_known_peers_display_name_unique;
ALTER TABLE teleporter_known_peers DROP COLUMN display_name;
DROP INDEX teleporter_gateway_invites_display_name_unique;
ALTER TABLE teleporter_gateway_invites DROP COLUMN display_name;
DROP INDEX teleporter_relays_display_name_unique;
ALTER TABLE teleporter_relays DROP COLUMN display_name;
