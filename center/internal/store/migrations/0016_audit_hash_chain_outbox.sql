-- +goose Up
-- T4-D：审计哈希链、链头与可靠 outbox。
--
-- 链按 (scope, scope_id) 分链：team 使用 team_id，account/platform 使用 0。
-- 存量行一律 hash_version=0（legacy）：不伪造历史，hash/prev_hash/chain_seq
-- 保持 NULL，校验与导出时标注为 legacy。
-- hash = sha256(prev_hash || canonical(event))，canonical 由 hash_version 定义；
-- 当前仅实现版本 1。
--
-- 关键操作先写 teleporter_audit_outbox（业务成功后的持久意图），由分发器串行
-- 追加进链；非关键事件 best-effort 直接追链。

ALTER TABLE teleporter_audit
    ADD COLUMN prev_hash BYTEA,
    ADD COLUMN hash BYTEA,
    ADD COLUMN chain_seq BIGINT;

-- 两步添加 hash_version，确保存量行被明确标记为 legacy（不加默认值就无法
-- 区分存量与新行；先加可空列并回填 0，再设置默认值与 NOT NULL）。
ALTER TABLE teleporter_audit ADD COLUMN hash_version INT;
UPDATE teleporter_audit SET hash_version = 0;
ALTER TABLE teleporter_audit ALTER COLUMN hash_version SET DEFAULT 1;
ALTER TABLE teleporter_audit ALTER COLUMN hash_version SET NOT NULL;

CREATE TABLE teleporter_audit_heads (
    scope        TEXT   NOT NULL,
    scope_id     BIGINT NOT NULL DEFAULT 0,
    last_hash    BYTEA,
    last_seq     BIGINT,
    hash_version INT,
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (scope, scope_id)
);

CREATE TABLE teleporter_audit_outbox (
    id           BIGSERIAL PRIMARY KEY,
    scope        TEXT   NOT NULL,
    scope_id     BIGINT NOT NULL DEFAULT 0,
    payload      JSONB  NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    processed_at TIMESTAMPTZ,
    attempts     INT    NOT NULL DEFAULT 0,
    last_error   TEXT   NOT NULL DEFAULT ''
);

-- 分发器按 id 顺序取待处理行；部分索引避免扫描已处理历史。
CREATE INDEX teleporter_audit_outbox_pending
    ON teleporter_audit_outbox (id)
    WHERE processed_at IS NULL;

-- 链校验按 (scope, team_id, chain_seq) 顺序扫描已链化行；team_id 对
-- account/platform 为 NULL（scope_id=0）。
CREATE INDEX teleporter_audit_chain_seq
    ON teleporter_audit (scope, team_id, chain_seq)
    WHERE chain_seq IS NOT NULL;

-- 导出按 id 升序流式扫描，可按 scope/team + at 过滤。
CREATE INDEX teleporter_audit_scope_team_at
    ON teleporter_audit (scope, team_id, at);

-- +goose Down
DROP INDEX IF EXISTS teleporter_audit_scope_team_at;
DROP INDEX IF EXISTS teleporter_audit_chain_seq;
DROP TABLE IF EXISTS teleporter_audit_outbox;
DROP TABLE IF EXISTS teleporter_audit_heads;
ALTER TABLE teleporter_audit
    DROP COLUMN IF EXISTS hash_version,
    DROP COLUMN IF EXISTS chain_seq,
    DROP COLUMN IF EXISTS hash,
    DROP COLUMN IF EXISTS prev_hash;
