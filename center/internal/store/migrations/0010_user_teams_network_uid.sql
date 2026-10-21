-- +goose Up
-- T1：用户 + 团队（租户）基线，网络内部标识切换为 network_uid。
--
-- 关键点：
--   * 每团队有且仅有 1 个 owner：部分唯一索引保证"至多 1 个"，
--     "至少 1 个"由应用事务（store 层）保证。
--   * 存量网络归入系统创建的"默认团队"（仅当存在存量网络时创建）。
--   * 六张网络子表内部引用由 network_id（slug）切换为 network_uid（BIGINT）。
--     若存量数据存在孤儿 network_id（对应网络已不存在），回填后 SET NOT NULL /
--     外键会失败并中止迁移：须先清理这些孤儿行（发布会因此 fail-closed）。
--   * 删除 teleporter_vnet_segments 是**不可逆**的：发布前必须备份；
--     存量节点 vnets 原样保留（JSONB），无需重分配。
--   * 保留 teleporter_meta.admin_password_hash 供首启 bootstrap；bootstrap
--     完成后清空，列在后续迁移（T2）删除。

CREATE TABLE teleporter_users (
    id                   BIGSERIAL PRIMARY KEY,
    username             TEXT NOT NULL UNIQUE,
    email                TEXT,                       -- 统一小写存储；NULL = 未设置
    display_name         TEXT NOT NULL DEFAULT '',
    password_hash        TEXT NOT NULL DEFAULT '',   -- 空 = 仅 OIDC 登录
    email_verified       BOOLEAN NOT NULL DEFAULT FALSE,
    must_change_password BOOLEAN NOT NULL DEFAULT FALSE,
    totp_enabled         BOOLEAN NOT NULL DEFAULT FALSE,
    totp_secret          TEXT NOT NULL DEFAULT '',
    disabled             BOOLEAN NOT NULL DEFAULT FALSE,
    created_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_login_at        TIMESTAMPTZ
);

-- 邮箱唯一性按小写值保证（NULL 不参与唯一冲突）
CREATE UNIQUE INDEX teleporter_users_email_lower ON teleporter_users (lower(email));

CREATE TABLE teleporter_user_tokens (
    id         BIGSERIAL PRIMARY KEY,
    user_id    BIGINT NOT NULL REFERENCES teleporter_users (id) ON DELETE CASCADE,
    kind       TEXT NOT NULL CHECK (kind IN ('verify_email', 'reset_password')),
    token_hash BYTEA NOT NULL UNIQUE,
    expires_at TIMESTAMPTZ NOT NULL,
    used_at    TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX teleporter_user_tokens_user_kind ON teleporter_user_tokens (user_id, kind);

CREATE TABLE teleporter_teams (
    id         BIGSERIAL PRIMARY KEY,
    slug       TEXT NOT NULL UNIQUE,
    name       TEXT NOT NULL DEFAULT '',
    kind       TEXT NOT NULL DEFAULT 'org' CHECK (kind IN ('personal', 'org')),
    created_by BIGINT REFERENCES teleporter_users (id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE teleporter_team_members (
    team_id   BIGINT NOT NULL REFERENCES teleporter_teams (id) ON DELETE CASCADE,
    user_id   BIGINT NOT NULL REFERENCES teleporter_users (id) ON DELETE CASCADE,
    role      TEXT NOT NULL CHECK (role IN ('owner', 'admin', 'operator', 'viewer')),
    joined_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (team_id, user_id)
);

-- 至多 1 个 owner（至少 1 个由应用事务保证）
CREATE UNIQUE INDEX teleporter_team_one_owner
    ON teleporter_team_members (team_id) WHERE role = 'owner';
CREATE INDEX teleporter_team_members_user ON teleporter_team_members (user_id);

CREATE TABLE teleporter_team_invites (
    id         BIGSERIAL PRIMARY KEY,
    team_id    BIGINT NOT NULL REFERENCES teleporter_teams (id) ON DELETE CASCADE,
    token_hash BYTEA NOT NULL UNIQUE,
    role       TEXT NOT NULL CHECK (role IN ('admin', 'operator', 'viewer')), -- 邀请不能授予 owner
    uses_left  INTEGER NOT NULL DEFAULT 1 CHECK (uses_left >= 0),
    expires_at TIMESTAMPTZ NOT NULL,
    created_by BIGINT REFERENCES teleporter_users (id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX teleporter_team_invites_team ON teleporter_team_invites (team_id);

CREATE TABLE teleporter_api_tokens (
    id           BIGSERIAL PRIMARY KEY,
    user_id      BIGINT NOT NULL REFERENCES teleporter_users (id) ON DELETE CASCADE,
    team_id      BIGINT NOT NULL REFERENCES teleporter_teams (id) ON DELETE CASCADE,
    name         TEXT NOT NULL DEFAULT '',
    token_hash   BYTEA NOT NULL UNIQUE,
    expires_at   TIMESTAMPTZ,
    last_used_at TIMESTAMPTZ,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX teleporter_api_tokens_user_team ON teleporter_api_tokens (user_id, team_id);

-- 审计保留，不设 team FK（团队删除后仍保留）
CREATE TABLE teleporter_audit (
    id            BIGSERIAL PRIMARY KEY,
    at            TIMESTAMPTZ NOT NULL DEFAULT now(),
    team_id       BIGINT,                             -- NULL = 账户级事件
    actor_user_id BIGINT,
    actor         TEXT NOT NULL DEFAULT '',
    roles         JSONB NOT NULL DEFAULT '[]'::jsonb,
    method        TEXT NOT NULL DEFAULT '',
    action        TEXT NOT NULL DEFAULT '',
    target        TEXT NOT NULL DEFAULT '',
    detail        JSONB NOT NULL DEFAULT '{}'::jsonb,
    ip            TEXT NOT NULL DEFAULT ''
);

CREATE INDEX teleporter_audit_team_at ON teleporter_audit (team_id, at DESC);

-- —— 存量网络归入默认团队（无存量网络则不创建团队）——
INSERT INTO teleporter_teams (slug, name, kind)
SELECT 'default', '默认团队', 'org'
WHERE EXISTS (SELECT 1 FROM teleporter_networks);

ALTER TABLE teleporter_networks ADD COLUMN uid BIGSERIAL;
ALTER TABLE teleporter_networks ADD COLUMN team_id BIGINT;
UPDATE teleporter_networks
SET team_id = (SELECT id FROM teleporter_teams WHERE slug = 'default');
ALTER TABLE teleporter_networks ALTER COLUMN team_id SET NOT NULL;
ALTER TABLE teleporter_networks
    ADD CONSTRAINT teleporter_networks_team_id_fkey
    FOREIGN KEY (team_id) REFERENCES teleporter_teams (id) ON DELETE RESTRICT;

-- 主键由 slug 切换为代理键 uid；slug 在团队内唯一
ALTER TABLE teleporter_networks DROP CONSTRAINT teleporter_networks_pkey;
ALTER TABLE teleporter_networks ADD PRIMARY KEY (uid);
ALTER TABLE teleporter_networks
    ADD CONSTRAINT teleporter_networks_team_id_id_key UNIQUE (team_id, id);
CREATE INDEX teleporter_networks_team_id ON teleporter_networks (team_id);

-- —— 清理历史遗留孤儿行 ——
-- 旧 DeleteNetwork 未级联清理时可能留下 network_id 指向已删除网络的行；
-- 这些行无法回填 network_uid/NOT NULL/FK，若不先删除会中止迁移（fail-closed）。
DELETE FROM teleporter_nodes       WHERE network_id NOT IN (SELECT id FROM teleporter_networks);
DELETE FROM teleporter_routes      WHERE network_id NOT IN (SELECT id FROM teleporter_networks);
DELETE FROM teleporter_acl         WHERE network_id NOT IN (SELECT id FROM teleporter_networks);
DELETE FROM teleporter_tokens      WHERE network_id NOT IN (SELECT id FROM teleporter_networks);
DELETE FROM teleporter_known_peers WHERE network_id NOT IN (SELECT id FROM teleporter_networks);
DELETE FROM teleporter_node_config WHERE network_id NOT IN (SELECT id FROM teleporter_networks);

-- —— 六张网络子表：network_id(slug) -> network_uid(BIGINT) ——

ALTER TABLE teleporter_nodes ADD COLUMN network_uid BIGINT;
UPDATE teleporter_nodes t SET network_uid = n.uid
FROM teleporter_networks n WHERE n.id = t.network_id;
ALTER TABLE teleporter_nodes ALTER COLUMN network_uid SET NOT NULL;
ALTER TABLE teleporter_nodes DROP COLUMN network_id;
ALTER TABLE teleporter_nodes
    ADD CONSTRAINT teleporter_nodes_network_uid_fkey
    FOREIGN KEY (network_uid) REFERENCES teleporter_networks (uid) ON DELETE CASCADE;
CREATE INDEX teleporter_nodes_network_uid ON teleporter_nodes (network_uid);

-- 路由唯一约束由全局 vnet_cidr 改为 (network_uid, vnet_cidr)：
-- 不同网络可复用相同虚拟段。
ALTER TABLE teleporter_routes ADD COLUMN network_uid BIGINT;
UPDATE teleporter_routes t SET network_uid = n.uid
FROM teleporter_networks n WHERE n.id = t.network_id;
ALTER TABLE teleporter_routes ALTER COLUMN network_uid SET NOT NULL;
ALTER TABLE teleporter_routes DROP CONSTRAINT teleporter_routes_pkey;
ALTER TABLE teleporter_routes DROP COLUMN network_id;
ALTER TABLE teleporter_routes
    ADD CONSTRAINT teleporter_routes_pkey PRIMARY KEY (network_uid, vnet_cidr);
ALTER TABLE teleporter_routes
    ADD CONSTRAINT teleporter_routes_network_uid_fkey
    FOREIGN KEY (network_uid) REFERENCES teleporter_networks (uid) ON DELETE CASCADE;
CREATE INDEX teleporter_routes_network_uid ON teleporter_routes (network_uid);

ALTER TABLE teleporter_acl ADD COLUMN network_uid BIGINT;
UPDATE teleporter_acl t SET network_uid = n.uid
FROM teleporter_networks n WHERE n.id = t.network_id;
ALTER TABLE teleporter_acl ALTER COLUMN network_uid SET NOT NULL;
ALTER TABLE teleporter_acl DROP COLUMN network_id;
ALTER TABLE teleporter_acl
    ADD CONSTRAINT teleporter_acl_network_uid_fkey
    FOREIGN KEY (network_uid) REFERENCES teleporter_networks (uid) ON DELETE CASCADE;
CREATE INDEX teleporter_acl_network_uid ON teleporter_acl (network_uid);

ALTER TABLE teleporter_tokens ADD COLUMN network_uid BIGINT;
UPDATE teleporter_tokens t SET network_uid = n.uid
FROM teleporter_networks n WHERE n.id = t.network_id;
ALTER TABLE teleporter_tokens ALTER COLUMN network_uid SET NOT NULL;
ALTER TABLE teleporter_tokens DROP COLUMN network_id;
ALTER TABLE teleporter_tokens
    ADD CONSTRAINT teleporter_tokens_network_uid_fkey
    FOREIGN KEY (network_uid) REFERENCES teleporter_networks (uid) ON DELETE CASCADE;
CREATE INDEX teleporter_tokens_network_uid ON teleporter_tokens (network_uid);

-- enroll token 创建者；存量 NULL（展示"未知"）
ALTER TABLE teleporter_tokens ADD COLUMN created_by BIGINT
    REFERENCES teleporter_users (id) ON DELETE SET NULL;
CREATE INDEX teleporter_tokens_created_by ON teleporter_tokens (created_by);

ALTER TABLE teleporter_known_peers ADD COLUMN network_uid BIGINT;
UPDATE teleporter_known_peers t SET network_uid = n.uid
FROM teleporter_networks n WHERE n.id = t.network_id;
ALTER TABLE teleporter_known_peers ALTER COLUMN network_uid SET NOT NULL;
ALTER TABLE teleporter_known_peers DROP COLUMN network_id;
ALTER TABLE teleporter_known_peers
    ADD CONSTRAINT teleporter_known_peers_network_uid_fkey
    FOREIGN KEY (network_uid) REFERENCES teleporter_networks (uid) ON DELETE CASCADE;
CREATE INDEX teleporter_known_peers_network_uid ON teleporter_known_peers (network_uid);

ALTER TABLE teleporter_node_config ADD COLUMN network_uid BIGINT;
UPDATE teleporter_node_config t SET network_uid = n.uid
FROM teleporter_networks n WHERE n.id = t.network_id;
ALTER TABLE teleporter_node_config ALTER COLUMN network_uid SET NOT NULL;
ALTER TABLE teleporter_node_config DROP COLUMN network_id;
ALTER TABLE teleporter_node_config
    ADD CONSTRAINT teleporter_node_config_network_uid_fkey
    FOREIGN KEY (network_uid) REFERENCES teleporter_networks (uid) ON DELETE CASCADE;
CREATE INDEX teleporter_node_config_network_uid ON teleporter_node_config (network_uid);

-- 全局地址池切段/网络段规划废弃（不可逆；发布前必须备份）。
-- 存量节点 vnets 保留，无需重分配。
DROP TABLE teleporter_vnet_segments;

-- +goose Down
-- 注意：0010 不可逆（teleporter_vnet_segments 已删除，段数据无法恢复）。
-- Down 仅尽力恢复结构；若已出现跨团队同名 slug / 同一虚拟段复用，
-- 恢复旧主键（networks.id / routes.vnet_cidr）会失败。
--
-- 先显式移除 0010 新增的外键/索引/主键，再回收列：Postgres 虽会随
-- DROP COLUMN 自动删除相关索引/约束，但 routes 的复合主键含 network_uid，
-- 必须先移除才能安全重加 (vnet_cidr) 主键；显式 IF EXISTS 保持 Down 可重入。

ALTER TABLE teleporter_node_config DROP CONSTRAINT IF EXISTS teleporter_node_config_network_uid_fkey;
DROP INDEX IF EXISTS teleporter_node_config_network_uid;
ALTER TABLE teleporter_known_peers DROP CONSTRAINT IF EXISTS teleporter_known_peers_network_uid_fkey;
DROP INDEX IF EXISTS teleporter_known_peers_network_uid;
ALTER TABLE teleporter_tokens DROP CONSTRAINT IF EXISTS teleporter_tokens_network_uid_fkey;
DROP INDEX IF EXISTS teleporter_tokens_network_uid;
ALTER TABLE teleporter_tokens DROP CONSTRAINT IF EXISTS teleporter_tokens_created_by_fkey;
DROP INDEX IF EXISTS teleporter_tokens_created_by;
ALTER TABLE teleporter_acl DROP CONSTRAINT IF EXISTS teleporter_acl_network_uid_fkey;
DROP INDEX IF EXISTS teleporter_acl_network_uid;
ALTER TABLE teleporter_routes DROP CONSTRAINT IF EXISTS teleporter_routes_pkey;
ALTER TABLE teleporter_routes DROP CONSTRAINT IF EXISTS teleporter_routes_network_uid_fkey;
DROP INDEX IF EXISTS teleporter_routes_network_uid;
ALTER TABLE teleporter_nodes DROP CONSTRAINT IF EXISTS teleporter_nodes_network_uid_fkey;
DROP INDEX IF EXISTS teleporter_nodes_network_uid;
ALTER TABLE teleporter_networks DROP CONSTRAINT IF EXISTS teleporter_networks_team_id_fkey;
ALTER TABLE teleporter_networks DROP CONSTRAINT IF EXISTS teleporter_networks_team_id_id_key;
DROP INDEX IF EXISTS teleporter_networks_team_id;

-- 恢复六张子表的 network_id（按 uid -> 当前网络 slug）
ALTER TABLE teleporter_node_config ADD COLUMN network_id TEXT;
UPDATE teleporter_node_config t SET network_id = n.id
FROM teleporter_networks n WHERE n.uid = t.network_uid;
ALTER TABLE teleporter_node_config ALTER COLUMN network_id SET NOT NULL;
ALTER TABLE teleporter_node_config DROP COLUMN network_uid;

ALTER TABLE teleporter_known_peers ADD COLUMN network_id TEXT;
UPDATE teleporter_known_peers t SET network_id = n.id
FROM teleporter_networks n WHERE n.uid = t.network_uid;
ALTER TABLE teleporter_known_peers ALTER COLUMN network_id SET NOT NULL;
ALTER TABLE teleporter_known_peers DROP COLUMN network_uid;

ALTER TABLE teleporter_tokens DROP COLUMN created_by;
ALTER TABLE teleporter_tokens ADD COLUMN network_id TEXT;
UPDATE teleporter_tokens t SET network_id = n.id
FROM teleporter_networks n WHERE n.uid = t.network_uid;
ALTER TABLE teleporter_tokens ALTER COLUMN network_id SET NOT NULL;
ALTER TABLE teleporter_tokens DROP COLUMN network_uid;

ALTER TABLE teleporter_acl ADD COLUMN network_id TEXT;
UPDATE teleporter_acl t SET network_id = n.id
FROM teleporter_networks n WHERE n.uid = t.network_uid;
ALTER TABLE teleporter_acl ALTER COLUMN network_id SET NOT NULL;
ALTER TABLE teleporter_acl DROP COLUMN network_uid;

ALTER TABLE teleporter_routes ADD COLUMN network_id TEXT;
UPDATE teleporter_routes t SET network_id = n.id
FROM teleporter_networks n WHERE n.uid = t.network_uid;
ALTER TABLE teleporter_routes ALTER COLUMN network_id SET NOT NULL;
ALTER TABLE teleporter_routes DROP COLUMN network_uid;
ALTER TABLE teleporter_routes ADD PRIMARY KEY (vnet_cidr);

ALTER TABLE teleporter_nodes ADD COLUMN network_id TEXT;
UPDATE teleporter_nodes t SET network_id = n.id
FROM teleporter_networks n WHERE n.uid = t.network_uid;
ALTER TABLE teleporter_nodes ALTER COLUMN network_id SET NOT NULL;
ALTER TABLE teleporter_nodes DROP COLUMN network_uid;

-- 恢复 networks 旧主键
ALTER TABLE teleporter_networks DROP CONSTRAINT IF EXISTS teleporter_networks_pkey;
ALTER TABLE teleporter_networks ADD PRIMARY KEY (id);
ALTER TABLE teleporter_networks DROP COLUMN team_id;
ALTER TABLE teleporter_networks DROP COLUMN uid;

DROP TABLE IF EXISTS teleporter_audit;
DROP TABLE IF EXISTS teleporter_api_tokens;
DROP TABLE IF EXISTS teleporter_team_invites;
DROP TABLE IF EXISTS teleporter_team_members;
DROP TABLE IF EXISTS teleporter_teams;
DROP TABLE IF EXISTS teleporter_user_tokens;
DROP TABLE IF EXISTS teleporter_users;

-- 段数据已丢失：仅恢复空表结构（0008）
CREATE TABLE teleporter_vnet_segments (
    id         BIGSERIAL PRIMARY KEY,
    cidr       TEXT NOT NULL,
    parent_id  BIGINT REFERENCES teleporter_vnet_segments (id),
    owner_type TEXT NOT NULL,
    owner_id   TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (owner_type, owner_id)
);
