-- +goose Up
-- Runtime admin password changes are persisted in center storage and take precedence over the initial hash from the config file.
ALTER TABLE teleporter_meta ADD COLUMN admin_password_hash TEXT NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE teleporter_meta DROP COLUMN admin_password_hash;
