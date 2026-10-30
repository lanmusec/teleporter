-- +goose Up
-- Overlay controller persistence snapshot: a single JSONB row holding gateway mappings, client VIPs/bindings, and
-- revision, used to rehydrate after a center restart. Address-pool usage is restored from the snapshot.
CREATE TABLE teleporter_overlay_state (
    id         SMALLINT PRIMARY KEY CHECK (id = 1),
    revision   BIGINT NOT NULL,
    state      JSONB NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- +goose Down
DROP TABLE teleporter_overlay_state;
