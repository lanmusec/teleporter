-- +goose Up
-- 网关入网从多用途 enroll token 收敛为组网内一次性邀请：
--   * 服务端只存邀请明文的 sha256，兑换成功即删除；
--   * 邀请绑定 known_peers 与 network_uid，随网络级联删除；
--   * 旧 teleporter_tokens 全部失效并移除（未使用令牌不可恢复）。
CREATE TABLE teleporter_gateway_invites (
    id          TEXT PRIMARY KEY,
    secret_hash BYTEA NOT NULL UNIQUE,
    network_uid BIGINT NOT NULL
                REFERENCES teleporter_networks (uid) ON DELETE CASCADE,
    created_by  BIGINT
                REFERENCES teleporter_users (id) ON DELETE SET NULL,
    expires_at  TIMESTAMPTZ NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX teleporter_gateway_invites_network_uid
    ON teleporter_gateway_invites (network_uid);
CREATE INDEX teleporter_gateway_invites_expires_at
    ON teleporter_gateway_invites (expires_at);

DROP TABLE teleporter_tokens;

-- +goose Down
-- 仅为旧二进制回滚重建空表；旧令牌 hash 不可逆，无法恢复明文。
DROP TABLE teleporter_gateway_invites;

CREATE TABLE teleporter_tokens (
    id          TEXT PRIMARY KEY,
    token_hash  BYTEA NOT NULL UNIQUE,
    expires_at  TIMESTAMPTZ NOT NULL,
    uses_left   INTEGER NOT NULL,
    used_by     JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    network_uid BIGINT NOT NULL
                REFERENCES teleporter_networks (uid) ON DELETE CASCADE,
    created_by  BIGINT
                REFERENCES teleporter_users (id) ON DELETE SET NULL
);

CREATE INDEX teleporter_tokens_network_uid ON teleporter_tokens (network_uid);
CREATE INDEX teleporter_tokens_created_by ON teleporter_tokens (created_by);
