-- +goose Up
-- C3: gateways report the applied config revision and a restart-pending flag (console shows stale/restart-pending).
ALTER TABLE teleporter_nodes ADD COLUMN applied_config_revision BIGINT NOT NULL DEFAULT 0;
ALTER TABLE teleporter_nodes ADD COLUMN restart_pending BOOLEAN NOT NULL DEFAULT FALSE;

-- +goose Down
ALTER TABLE teleporter_nodes DROP COLUMN restart_pending;
ALTER TABLE teleporter_nodes DROP COLUMN applied_config_revision;
