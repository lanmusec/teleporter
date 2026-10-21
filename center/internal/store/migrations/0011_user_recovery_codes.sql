-- +goose Up
-- T2：TOTP 恢复码（仅存哈希、单次使用）；删除 T1 遗留的 meta 管理员密码列。
--
-- 恢复码以 (user_id, code_hash) 为主键：SetUserRecoveryCodes 全量替换（先删后插），
-- ConsumeRecoveryCode 以 used_at IS NULL 为条件原子单次消费。只存 sha256，不存明文。

CREATE TABLE teleporter_user_recovery_codes (
    user_id   BIGINT NOT NULL REFERENCES teleporter_users (id) ON DELETE CASCADE,
    code_hash BYTEA NOT NULL,
    used_at   TIMESTAMPTZ,
    PRIMARY KEY (user_id, code_hash)
);

-- 0010 保留该列仅供 T1 首启 bootstrap 回退读取；T2 起管理员身份已在 users 表，
-- 不再需要。bootstrap 对缺失列容错（返回空 hash）。
ALTER TABLE teleporter_meta DROP COLUMN IF EXISTS admin_password_hash;

-- 团队审计按 id 降序分页（ListTeamAudit：WHERE team_id=? AND id<? ORDER BY id DESC）。
CREATE INDEX teleporter_audit_team_id_id ON teleporter_audit (team_id, id DESC);

-- +goose Down
-- 尽力恢复：重建 meta 列（旧值不可恢复，默认空）与恢复码表。
DROP INDEX IF EXISTS teleporter_audit_team_id_id;
ALTER TABLE teleporter_meta ADD COLUMN IF NOT EXISTS admin_password_hash TEXT NOT NULL DEFAULT '';
DROP TABLE IF EXISTS teleporter_user_recovery_codes;
