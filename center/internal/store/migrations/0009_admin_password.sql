-- +goose Up
-- 运行时修改管理员密码：持久化在中心存储，优先于配置文件中的初始 hash。
ALTER TABLE teleporter_meta ADD COLUMN admin_password_hash TEXT NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE teleporter_meta DROP COLUMN admin_password_hash;
