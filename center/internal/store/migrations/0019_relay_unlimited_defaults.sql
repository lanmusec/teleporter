-- +goose Up
-- Relay per-circuit limits now default to unlimited (0/0). Only rows still at the old system defaults are migrated;
-- admin-customized quotas are left unchanged.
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
