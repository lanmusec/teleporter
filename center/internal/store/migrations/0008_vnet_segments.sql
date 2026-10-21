-- +goose Up
-- 网络虚拟段规划：池 → 段 → 节点虚拟段。
-- owner_type/owner_id 间接化与 parent_id 层级为多用户/多租户预留
-- （未来"池 → 租户段 → 网络段"仅增数据不改结构）。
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
