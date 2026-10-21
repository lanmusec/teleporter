-- +goose Up
-- T4-A1：平台管理员、团队停用（控制面）与审计 scope。
--
-- scope 取值 team/account/platform；T4-D 会在此基础上增加 hash 列与 legacy
-- 兼容，本迁移不预置 CHECK，避免阻塞后续 scope 扩展。
-- 停用团队只做控制面处置（撤销会话/API Token/邀请/enroll token，拒绝
-- Register/Sync）；数据面缓存失效需另行吊销节点（见 docs/t4-platform-peering-ha-design.md §3.3）。

CREATE TABLE teleporter_platform_admins (
    user_id    BIGINT PRIMARY KEY REFERENCES teleporter_users (id) ON DELETE CASCADE,
    granted_by BIGINT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

ALTER TABLE teleporter_teams
    ADD COLUMN suspended_at     TIMESTAMPTZ,
    ADD COLUMN suspended_reason TEXT NOT NULL DEFAULT '',
    ADD COLUMN suspended_by     BIGINT;

ALTER TABLE teleporter_audit ADD COLUMN scope TEXT NOT NULL DEFAULT 'team';
UPDATE teleporter_audit SET scope = 'team' WHERE team_id IS NOT NULL;
UPDATE teleporter_audit SET scope = 'account' WHERE team_id IS NULL;

CREATE INDEX teleporter_audit_scope_at ON teleporter_audit (scope, at DESC);

-- 中继配置来源：default = 0006 预置的系统默认；deployment = 部署配置首启种子；
-- platform = 平台/私有管理员 API 修改。EnsureRelayConfig 只覆盖 default。
ALTER TABLE teleporter_relay_config ADD COLUMN source TEXT NOT NULL DEFAULT 'default';

-- +goose Down
DROP INDEX IF EXISTS teleporter_audit_scope_at;
ALTER TABLE teleporter_audit DROP COLUMN IF EXISTS scope;
ALTER TABLE teleporter_relay_config DROP COLUMN IF EXISTS source;
ALTER TABLE teleporter_teams
    DROP COLUMN IF EXISTS suspended_at,
    DROP COLUMN IF EXISTS suspended_reason,
    DROP COLUMN IF EXISTS suspended_by;
DROP TABLE IF EXISTS teleporter_platform_admins;
