-- +goose Up
CREATE TABLE overlink_acl (
    id          BIGSERIAL PRIMARY KEY,
    source_vnet TEXT NOT NULL,
    dest_vnet   TEXT NOT NULL,
    protocol    TEXT NOT NULL DEFAULT 'any',
    ports       TEXT NOT NULL DEFAULT ''
);

CREATE INDEX overlink_acl_dest_vnet ON overlink_acl (dest_vnet);

-- +goose Down
DROP TABLE overlink_acl;
