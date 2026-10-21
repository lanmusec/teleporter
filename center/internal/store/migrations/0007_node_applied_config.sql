-- +goose Up
-- C3：网关上报已应用配置版本与"待重启"标记（控制台落后指示/待重启标记）。
ALTER TABLE teleporter_nodes ADD COLUMN applied_config_revision BIGINT NOT NULL DEFAULT 0;
ALTER TABLE teleporter_nodes ADD COLUMN restart_pending BOOLEAN NOT NULL DEFAULT FALSE;

-- +goose Down
ALTER TABLE teleporter_nodes DROP COLUMN restart_pending;
ALTER TABLE teleporter_nodes DROP COLUMN applied_config_revision;
