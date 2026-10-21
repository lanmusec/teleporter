-- +goose Up
-- T3：OIDC 身份绑定。同一 (issuer, subject) 全局唯一；同一用户在同一 issuer
-- 下至多一个 subject（UNIQUE(user_id, issuer)）。邮箱仅为 IdP 声明快照，
-- 不参与按邮箱自动关联账号。用户删除时级联清理绑定。

CREATE TABLE teleporter_user_identities (
    issuer     TEXT NOT NULL,
    subject    TEXT NOT NULL,
    user_id    BIGINT NOT NULL REFERENCES teleporter_users (id) ON DELETE CASCADE,
    email      TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (issuer, subject),
    UNIQUE (user_id, issuer)
);

-- +goose Down
DROP TABLE IF EXISTS teleporter_user_identities;
