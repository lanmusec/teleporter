-- +goose Up
CREATE TABLE overlink_nodes (
    peer_id           TEXT PRIMARY KEY,
    addrs             JSONB NOT NULL DEFAULT '[]',
    relay_addrs       JSONB NOT NULL DEFAULT '[]',
    reachable_subnets JSONB NOT NULL DEFAULT '[]',
    vnets             JSONB NOT NULL DEFAULT '[]',
    version           TEXT NOT NULL DEFAULT '',
    last_seen         TIMESTAMPTZ NOT NULL
);

CREATE TABLE overlink_routes (
    vnet_cidr   TEXT PRIMARY KEY,
    real_subnet TEXT NOT NULL,
    peer_id     TEXT NOT NULL REFERENCES overlink_nodes (peer_id) ON DELETE CASCADE
);

CREATE TABLE overlink_meta (
    id       BOOL PRIMARY KEY DEFAULT TRUE CHECK (id),
    revision BIGINT NOT NULL DEFAULT 0
);
INSERT INTO overlink_meta (id, revision) VALUES (TRUE, 0);

-- +goose Down
DROP TABLE overlink_routes;
DROP TABLE overlink_nodes;
DROP TABLE overlink_meta;
