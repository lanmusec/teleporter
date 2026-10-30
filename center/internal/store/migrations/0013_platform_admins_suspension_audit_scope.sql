-- +goose Up
-- T4-A1: platform admins, team suspension (control plane), and audit scope.
--
-- scope is one of team/account/platform; T4-D adds hash columns and legacy
-- compatibility on top of this, and this migration adds no CHECK to avoid blocking later scope expansion.
-- Suspending a team is a control-plane action only (revoke sessions/API Tokens/invites/enroll tokens, reject
-- Register/Sync); invalidating data-plane caches requires separately revoking nodes.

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

-- Relay config source: default = system defaults seeded by 0006; deployment = first-start seed from deployment config;
-- platform = modified via platform/private admin API. EnsureRelayConfig overwrites only default.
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
