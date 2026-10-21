-- +goose Up
CREATE TABLE teleporter_acl (
    id          BIGSERIAL PRIMARY KEY,
    source_vnet TEXT NOT NULL,
    dest_vnet   TEXT NOT NULL,
    protocol    TEXT NOT NULL DEFAULT 'any',
    ports       TEXT NOT NULL DEFAULT ''
);

CREATE INDEX teleporter_acl_dest_vnet ON teleporter_acl (dest_vnet);

-- +goose Down
DROP TABLE teleporter_acl;
