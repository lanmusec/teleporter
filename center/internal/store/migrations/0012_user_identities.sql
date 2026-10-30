-- +goose Up
-- T3: OIDC identity bindings. (issuer, subject) is globally unique; a user has at most
-- one subject per issuer (UNIQUE(user_id, issuer)). The email is only an IdP claim snapshot and is
-- not used for automatic account linking by email. Bindings are removed by cascade when a user is deleted.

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
