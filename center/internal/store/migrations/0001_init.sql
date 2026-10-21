-- +goose Up
CREATE TABLE teleporter_nodes (
    peer_id           TEXT PRIMARY KEY,
    addrs             JSONB NOT NULL DEFAULT '[]',
    relay_addrs       JSONB NOT NULL DEFAULT '[]',
    reachable_subnets JSONB NOT NULL DEFAULT '[]',
    vnets             JSONB NOT NULL DEFAULT '[]',
    version           TEXT NOT NULL DEFAULT '',
    last_seen         TIMESTAMPTZ NOT NULL
);

CREATE TABLE teleporter_routes (
    vnet_cidr   TEXT PRIMARY KEY,
    real_subnet TEXT NOT NULL,
    peer_id     TEXT NOT NULL REFERENCES teleporter_nodes (peer_id) ON DELETE CASCADE
);

CREATE TABLE teleporter_meta (
    id       BOOL PRIMARY KEY DEFAULT TRUE CHECK (id),
    revision BIGINT NOT NULL DEFAULT 0
);
INSERT INTO teleporter_meta (id, revision) VALUES (TRUE, 0);

-- +goose Down
DROP TABLE teleporter_routes;
DROP TABLE teleporter_nodes;
DROP TABLE teleporter_meta;
