-- +goose Up
-- 0017_single_tenant：单租户私有部署模型（破坏性；升级前必须 pg_dump 备份）。
--
-- 产品收敛：取消团队/邀请/平台管理员/API Token/OIDC/恢复码/邮箱/MFA/peering/
-- vnet placement。保留多用户：users.role ∈ {admin,user}；任意已登录用户可
-- 创建网络并成为 owner；owner 可把已存在用户加为只读成员。
--
-- 数据映射（不可逆）：
--   1. 全局 network slug 冲突：保留 uid 最小者，其余改为 left(slug,23)-uid。
--   2. 原团队 owner -> role='admin'；若仍无 admin，提升 id 最小的用户。
--   3. networks.owner_user_id 填 bootstrap admin：优先 default 团队 owner，
--      其次最低 id 的启用 admin/启用用户（最后回退任意 admin/用户）；
--      有网络但完全无用户时迁移显式失败，要求恢复备份。
--   4. 原团队非 owner 成员 -> 该团队全部网络的只读成员（网络 owner 除外）。
--   5. 删除旧团队/邀请/API Token/平台/OIDC/MFA/peering 表、列、索引。
--   6. 审计表 drop/recreate：旧的按 (scope, team_id) 分链历史不保留，
--      从 hash_version=2 的单一全局链重新开始（旧历史只在备份中）。
--      teleporter_audit / _heads / _outbox 均为空表。
--
-- Down 迁移明确不支持：结构可重建但团队/成员/旧审计数据无法恢复，必须从
-- 迁移前备份恢复。

-- —— 1. 审计：重建为单一全局 v2 链（旧历史丢弃）——
DROP TABLE IF EXISTS teleporter_audit_outbox;
DROP TABLE IF EXISTS teleporter_audit_heads;
DROP TABLE IF EXISTS teleporter_audit;

CREATE TABLE teleporter_audit (
    id            BIGSERIAL PRIMARY KEY,
    at            TIMESTAMPTZ NOT NULL DEFAULT now(),
    actor_user_id BIGINT,
    actor         TEXT NOT NULL DEFAULT '',
    roles         JSONB NOT NULL DEFAULT '[]'::jsonb,
    method        TEXT NOT NULL DEFAULT '',
    action        TEXT NOT NULL DEFAULT '',
    target        TEXT NOT NULL DEFAULT '',
    detail        JSONB NOT NULL DEFAULT '{}'::jsonb,
    ip            TEXT NOT NULL DEFAULT '',
    prev_hash     BYTEA,
    hash          BYTEA,
    chain_seq     BIGINT,
    hash_version  INT NOT NULL DEFAULT 2
);

CREATE INDEX teleporter_audit_at ON teleporter_audit (at DESC);
CREATE INDEX teleporter_audit_chain_seq
    ON teleporter_audit (chain_seq) WHERE chain_seq IS NOT NULL;

CREATE TABLE teleporter_audit_heads (
    id           BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (id),
    last_hash    BYTEA,
    last_seq     BIGINT,
    hash_version INT,
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE teleporter_audit_outbox (
    id           BIGSERIAL PRIMARY KEY,
    payload      JSONB  NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    processed_at TIMESTAMPTZ,
    attempts     INT    NOT NULL DEFAULT 0,
    last_error   TEXT   NOT NULL DEFAULT ''
);

CREATE INDEX teleporter_audit_outbox_pending
    ON teleporter_audit_outbox (id)
    WHERE processed_at IS NULL;

-- —— 2. 全局用户角色：原团队 owner -> admin；确保至少一个 admin ——
ALTER TABLE teleporter_users ADD COLUMN role TEXT NOT NULL DEFAULT 'user';

UPDATE teleporter_users u
SET role = 'admin'
WHERE EXISTS (
    SELECT 1 FROM teleporter_team_members m
    WHERE m.user_id = u.id AND m.role = 'owner'
);

UPDATE teleporter_users
SET role = 'admin'
WHERE id = (SELECT id FROM teleporter_users ORDER BY id LIMIT 1)
  AND NOT EXISTS (SELECT 1 FROM teleporter_users WHERE role = 'admin');

ALTER TABLE teleporter_users
    ADD CONSTRAINT teleporter_users_role_check CHECK (role IN ('admin', 'user'));

-- —— 3. 网络 slug 去重：保留最小 uid，其余改为 left(slug,23)-uid ——
-- 循环处理二次冲突（改名后可能与既有 slug 再撞）；uid 全局唯一保证收敛。
-- +goose StatementBegin
DO $$
DECLARE
    dup_uid BIGINT;
BEGIN
    FOR i IN 1..1000 LOOP
        SELECT uid INTO dup_uid FROM (
            SELECT uid, row_number() OVER (PARTITION BY id ORDER BY uid) AS rn
            FROM teleporter_networks
        ) ranked
        WHERE rn > 1
        ORDER BY uid
        LIMIT 1;
        EXIT WHEN dup_uid IS NULL;
        UPDATE teleporter_networks
        SET id = left(id, 23) || '-' || uid
        WHERE uid = dup_uid;
        dup_uid := NULL;
    END LOOP;

    IF EXISTS (
        SELECT 1 FROM (
            SELECT id, row_number() OVER (PARTITION BY id ORDER BY uid) AS rn
            FROM teleporter_networks
        ) ranked WHERE rn > 1
    ) THEN
        RAISE EXCEPTION '0017_single_tenant: could not make network slugs globally unique';
    END IF;
END $$;
-- +goose StatementEnd

-- —— 4. 网络 owner（全局唯一 slug 由后面的 UNIQUE 约束保证）——
ALTER TABLE teleporter_networks ADD COLUMN owner_user_id BIGINT;

-- +goose StatementBegin
DO $$
DECLARE
    bootstrap BIGINT;
BEGIN
    IF EXISTS (SELECT 1 FROM teleporter_networks)
       AND NOT EXISTS (SELECT 1 FROM teleporter_users) THEN
        RAISE EXCEPTION '0017_single_tenant: networks exist but no users; restore the pre-migration backup and create an admin first';
    END IF;

    -- 优先 default 团队 owner。
    SELECT m.user_id INTO bootstrap
    FROM teleporter_team_members m
    JOIN teleporter_teams t ON t.id = m.team_id
    WHERE t.slug = 'default' AND m.role = 'owner'
    ORDER BY m.user_id
    LIMIT 1;

    IF bootstrap IS NULL THEN
        SELECT id INTO bootstrap FROM teleporter_users
        WHERE role = 'admin' AND NOT disabled ORDER BY id LIMIT 1;
    END IF;
    IF bootstrap IS NULL THEN
        SELECT id INTO bootstrap FROM teleporter_users
        WHERE NOT disabled ORDER BY id LIMIT 1;
    END IF;
    IF bootstrap IS NULL THEN
        SELECT id INTO bootstrap FROM teleporter_users
        WHERE role = 'admin' ORDER BY id LIMIT 1;
    END IF;
    IF bootstrap IS NULL THEN
        SELECT id INTO bootstrap FROM teleporter_users ORDER BY id LIMIT 1;
    END IF;

    IF bootstrap IS NOT NULL THEN
        UPDATE teleporter_networks SET owner_user_id = bootstrap WHERE owner_user_id IS NULL;
    END IF;

    IF EXISTS (SELECT 1 FROM teleporter_networks WHERE owner_user_id IS NULL) THEN
        RAISE EXCEPTION '0017_single_tenant: unable to assign an owner to existing networks; restore the pre-migration backup';
    END IF;
END $$;
-- +goose StatementEnd

ALTER TABLE teleporter_networks ALTER COLUMN owner_user_id SET NOT NULL;
ALTER TABLE teleporter_networks
    ADD CONSTRAINT teleporter_networks_owner_user_id_fkey
    FOREIGN KEY (owner_user_id) REFERENCES teleporter_users (id) ON DELETE RESTRICT;
CREATE INDEX teleporter_networks_owner_user_id ON teleporter_networks (owner_user_id);

-- —— 5. 只读网络成员：映射原团队非 owner 成员（owner 除外）——
CREATE TABLE teleporter_network_members (
    network_uid BIGINT NOT NULL REFERENCES teleporter_networks (uid) ON DELETE CASCADE,
    user_id     BIGINT NOT NULL REFERENCES teleporter_users (id) ON DELETE CASCADE,
    added_by    BIGINT REFERENCES teleporter_users (id) ON DELETE SET NULL,
    added_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (network_uid, user_id)
);

CREATE INDEX teleporter_network_members_user ON teleporter_network_members (user_id);

INSERT INTO teleporter_network_members (network_uid, user_id, added_by, added_at)
SELECT n.uid, m.user_id, n.owner_user_id, m.joined_at
FROM teleporter_networks n
JOIN teleporter_team_members m ON m.team_id = n.team_id
WHERE m.role <> 'owner'
  AND m.user_id <> n.owner_user_id
ON CONFLICT DO NOTHING;

-- —— 6. 删除网络上的团队/placement 结构，slug 改为全局唯一 ——
ALTER TABLE teleporter_networks DROP CONSTRAINT IF EXISTS teleporter_networks_team_id_id_key;
ALTER TABLE teleporter_networks DROP CONSTRAINT IF EXISTS teleporter_networks_team_id_fkey;
DROP INDEX IF EXISTS teleporter_networks_team_id;
ALTER TABLE teleporter_networks DROP COLUMN IF EXISTS team_id;
DROP INDEX IF EXISTS teleporter_networks_vnet_placement;
ALTER TABLE teleporter_networks DROP COLUMN IF EXISTS vnet_placement;
ALTER TABLE teleporter_networks DROP COLUMN IF EXISTS placement_locked;
ALTER TABLE teleporter_networks ADD CONSTRAINT teleporter_networks_id_key UNIQUE (id);

-- —— 7. 用户：删除邮箱/MFA 列（email 唯一索引先删）——
DROP INDEX IF EXISTS teleporter_users_email_lower;
ALTER TABLE teleporter_users
    DROP COLUMN IF EXISTS email,
    DROP COLUMN IF EXISTS display_name,
    DROP COLUMN IF EXISTS email_verified,
    DROP COLUMN IF EXISTS totp_enabled,
    DROP COLUMN IF EXISTS totp_secret;

-- —— 8. 中继配置不再有来源列（部署种子/平台覆盖语义删除）——
ALTER TABLE teleporter_relay_config DROP COLUMN IF EXISTS source;

-- —— 9. 删除旧团队/邀请/机器凭据/身份/恢复码/peering 表 ——
DROP TABLE IF EXISTS teleporter_peerings;
DROP TABLE IF EXISTS teleporter_team_invites;
DROP TABLE IF EXISTS teleporter_api_tokens;
DROP TABLE IF EXISTS teleporter_platform_admins;
DROP TABLE IF EXISTS teleporter_user_tokens;
DROP TABLE IF EXISTS teleporter_user_recovery_codes;
DROP TABLE IF EXISTS teleporter_user_identities;
DROP TABLE IF EXISTS teleporter_team_members;
DROP TABLE IF EXISTS teleporter_teams;

-- +goose Down
-- 0017 是破坏性迁移：团队/成员/邀请/API Token/OIDC/MFA/peering/placement
-- 数据与旧审计链已在 Up 中删除，无法通过结构回滚恢复。
-- +goose StatementBegin
DO $$
BEGIN
    RAISE EXCEPTION '0017_single_tenant is destructive and cannot be rolled back; restore the pre-migration backup';
END $$;
-- +goose StatementEnd
