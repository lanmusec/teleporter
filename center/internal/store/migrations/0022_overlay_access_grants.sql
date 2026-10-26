-- +goose Up
-- 0022: overlay state v2 -> v3。
-- target 对象更名为 access grant，嵌套的 gateway allowlist 更名为真实地址。
-- 只改 teleporter_overlay_state.state JSONB，不改表结构；保留数组顺序、
-- 缺失与空数组的区别、revision 和 updated_at。

-- +goose StatementBegin
DO $$
DECLARE
    current_state    JSONB;
    version_text     TEXT;
    rebuilt_gateways JSONB;
BEGIN
    SELECT state INTO current_state
    FROM teleporter_overlay_state
    WHERE id = 1
    FOR UPDATE;
    IF NOT FOUND THEN
        RETURN;
    END IF;

    version_text := current_state->>'version';
    IF version_text IS NULL OR version_text NOT IN ('1', '2', '3') THEN
        RAISE EXCEPTION '0022: unsupported overlay state version %', COALESCE(version_text, '<missing>');
    END IF;

    IF version_text = '3' THEN
        -- 重复执行 Up 必须幂等；但残缺的新格式不能假装已迁移。
        IF current_state ? 'targets' OR current_state ? 'next_target_id' THEN
            RAISE EXCEPTION '0022: version 3 still contains legacy target keys';
        END IF;
        IF current_state ? 'gateways' AND jsonb_typeof(current_state->'gateways') <> 'array' THEN
            RAISE EXCEPTION '0022: gateways must be an array';
        END IF;
        IF EXISTS (
            SELECT 1
            FROM jsonb_array_elements(COALESCE(current_state->'gateways', '[]'::jsonb)) AS gw
            WHERE gw ? 'allowed_targets'
        ) THEN
            RAISE EXCEPTION '0022: version 3 still contains legacy gateway allowed_targets';
        END IF;
        RETURN;
    END IF;

    IF current_state ? 'targets' AND jsonb_typeof(current_state->'targets') <> 'array' THEN
        RAISE EXCEPTION '0022: targets must be an array';
    END IF;
    IF current_state ? 'gateways' THEN
        IF jsonb_typeof(current_state->'gateways') <> 'array' THEN
            RAISE EXCEPTION '0022: gateways must be an array';
        END IF;
        IF EXISTS (
            SELECT 1
            FROM jsonb_array_elements(current_state->'gateways') AS gw
            WHERE jsonb_typeof(gw) <> 'object'
        ) THEN
            RAISE EXCEPTION '0022: each gateway must be an object';
        END IF;
        SELECT jsonb_agg(
                   CASE
                       WHEN gw ? 'allowed_targets' THEN
                           (gw - 'allowed_targets') ||
                           jsonb_build_object('allowed_real_addresses', gw->'allowed_targets')
                       ELSE gw
                   END
                   ORDER BY ord
               )
        INTO rebuilt_gateways
        FROM jsonb_array_elements(current_state->'gateways') WITH ORDINALITY AS entries(gw, ord);
    END IF;

    UPDATE teleporter_overlay_state
    SET state =
        (current_state - 'targets' - 'next_target_id')
        || jsonb_build_object('version', 3)
        || CASE WHEN current_state ? 'targets'
                THEN jsonb_build_object('access_grants', current_state->'targets')
                ELSE '{}'::jsonb END
        || CASE WHEN current_state ? 'next_target_id'
                THEN jsonb_build_object('next_access_grant_id', current_state->'next_target_id')
                ELSE '{}'::jsonb END
        || CASE WHEN current_state ? 'gateways'
                THEN jsonb_build_object('gateways', COALESCE(rebuilt_gateways, '[]'::jsonb))
                ELSE '{}'::jsonb END
    WHERE id = 1;
END $$;
-- +goose StatementEnd

-- +goose Down
-- 仅在停止新版中心并完成备份后手工执行；恢复旧中心前必须回到 v2。
-- +goose StatementBegin
DO $$
DECLARE
    current_state    JSONB;
    version_text     TEXT;
    rebuilt_gateways JSONB;
BEGIN
    SELECT state INTO current_state
    FROM teleporter_overlay_state
    WHERE id = 1
    FOR UPDATE;
    IF NOT FOUND THEN
        RETURN;
    END IF;

    version_text := current_state->>'version';
    IF version_text IS DISTINCT FROM '3' THEN
        RAISE EXCEPTION '0022 down: overlay state version must be 3, got %', COALESCE(version_text, '<missing>');
    END IF;
    IF current_state ? 'targets' OR current_state ? 'next_target_id' THEN
        RAISE EXCEPTION '0022 down: state already contains legacy target keys';
    END IF;
    IF current_state ? 'gateways' AND jsonb_typeof(current_state->'gateways') <> 'array' THEN
        RAISE EXCEPTION '0022 down: gateways must be an array';
    END IF;
    IF EXISTS (
        SELECT 1
        FROM jsonb_array_elements(COALESCE(current_state->'gateways', '[]'::jsonb)) AS gw
        WHERE gw ? 'allowed_targets'
    ) THEN
        RAISE EXCEPTION '0022 down: gateway still contains legacy allowed_targets';
    END IF;

    IF current_state ? 'gateways' THEN
        SELECT jsonb_agg(
                   CASE
                       WHEN gw ? 'allowed_real_addresses' THEN
                           (gw - 'allowed_real_addresses') ||
                           jsonb_build_object('allowed_targets', gw->'allowed_real_addresses')
                       ELSE gw
                   END
                   ORDER BY ord
               )
        INTO rebuilt_gateways
        FROM jsonb_array_elements(current_state->'gateways') WITH ORDINALITY AS entries(gw, ord);
    END IF;

    UPDATE teleporter_overlay_state
    SET state =
        (current_state - 'access_grants' - 'next_access_grant_id')
        || jsonb_build_object('version', 2)
        || CASE WHEN current_state ? 'access_grants'
                THEN jsonb_build_object('targets', current_state->'access_grants')
                ELSE '{}'::jsonb END
        || CASE WHEN current_state ? 'next_access_grant_id'
                THEN jsonb_build_object('next_target_id', current_state->'next_access_grant_id')
                ELSE '{}'::jsonb END
        || CASE WHEN current_state ? 'gateways'
                THEN jsonb_build_object('gateways', COALESCE(rebuilt_gateways, '[]'::jsonb))
                ELSE '{}'::jsonb END
    WHERE id = 1;
END $$;
-- +goose StatementEnd
