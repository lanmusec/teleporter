-- +goose Up
-- 中继单电路限额默认改为不限制（0/0）。仅迁移仍为旧系统默认值的行，
-- 管理员自定义过的配额保持不变。
UPDATE teleporter_relay_config
SET config = jsonb_set(
        jsonb_set(config, '{circuit_duration_sec}', '0'::jsonb),
        '{circuit_data_bytes}', '0'::jsonb)
WHERE id = 1
  AND jsonb_typeof(config->'circuit_duration_sec') = 'number'
  AND jsonb_typeof(config->'circuit_data_bytes') = 'number'
  AND (config->>'circuit_duration_sec')::numeric = 120
  AND (config->>'circuit_data_bytes')::numeric = 134217728;

-- +goose Down
UPDATE teleporter_relay_config
SET config = jsonb_set(
        jsonb_set(config, '{circuit_duration_sec}', '120'::jsonb),
        '{circuit_data_bytes}', '134217728'::jsonb)
WHERE id = 1
  AND jsonb_typeof(config->'circuit_duration_sec') = 'number'
  AND jsonb_typeof(config->'circuit_data_bytes') = 'number'
  AND (config->>'circuit_duration_sec')::numeric = 0
  AND (config->>'circuit_data_bytes')::numeric = 0;
