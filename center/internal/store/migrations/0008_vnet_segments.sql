-- +goose Up
-- Network virtual-segment planning: pool -> segment -> node virtual segments.
-- The owner_type/owner_id indirection and parent_id hierarchy are reserved for multi-user/multi-tenant use
-- (a future "pool -> tenant segment -> network segment" model only adds data, not schema).
CREATE TABLE teleporter_vnet_segments (
    id         BIGSERIAL PRIMARY KEY,
    cidr       TEXT NOT NULL,
    parent_id  BIGINT REFERENCES teleporter_vnet_segments(id),
    owner_type TEXT NOT NULL,
    owner_id   TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (owner_type, owner_id)
);

-- +goose Down
DROP TABLE teleporter_vnet_segments;
