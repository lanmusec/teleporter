-- +goose Up
-- overlay 控制器持久化快照：单行 JSONB，保存网关映射、客户端 VIP/绑定和
-- revision，供中心重启 rehydrate。地址池使用情况由快照恢复。
CREATE TABLE teleporter_overlay_state (
    id         SMALLINT PRIMARY KEY CHECK (id = 1),
    revision   BIGINT NOT NULL,
    state      JSONB NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- +goose Down
DROP TABLE teleporter_overlay_state;
