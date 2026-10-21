-- +goose Up
CREATE TABLE teleporter_relays (
    peer_id          TEXT PRIMARY KEY,
    addrs            JSONB NOT NULL DEFAULT '[]',
    region           TEXT NOT NULL DEFAULT '',
    max_reservations INTEGER NOT NULL DEFAULT 0,
    last_seen        TIMESTAMPTZ NOT NULL
);

-- +goose Down
DROP TABLE teleporter_relays;
