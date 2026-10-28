-- +goose Up
-- 0024: overlay state v3 -> v4。
-- 访问授权改为网络级：删除 allowed_user_ids。网络成员关系由客户端加入凭据
-- 保证，授权本身不再保存用户列表。只改 teleporter_overlay_state.state JSONB，
-- 不改表结构；保留数组顺序、revision 和 updated_at。

-- +goose StatementBegin
DO $$
DECLARE
    current_state  JSONB;
    version_text   TEXT;
    rebuilt_grants JSONB;
BEGIN
    SELECT state INTO current_state
    FROM teleporter_overlay_state
    WHERE id = 1
    FOR UPDATE;
    IF NOT FOUND THEN
        RETURN;
    END IF;

    version_text := current_state->>'version';
    IF version_text IS NULL OR version_text NOT IN ('3', '4') THEN
        RAISE EXCEPTION '0024: unsupported overlay state version %', COALESCE(version_text, '<missing>');
    END IF;

    IF current_state ? 'access_grants' AND jsonb_typeof(current_state->'access_grants') <> 'array' THEN
        RAISE EXCEPTION '0024: access_grants must be an array';
    END IF;
    IF EXISTS (
        SELECT 1
        FROM jsonb_array_elements(COALESCE(current_state->'access_grants', '[]'::jsonb)) AS g
        WHERE jsonb_typeof(g) <> 'object'
    ) THEN
        RAISE EXCEPTION '0024: each access grant must be an object';
    END IF;

    IF version_text = '4' THEN
        -- 重复执行 Up 必须幂等；但残留的旧字段不能假装已迁移。
        IF EXISTS (
            SELECT 1
            FROM jsonb_array_elements(COALESCE(current_state->'access_grants', '[]'::jsonb)) AS g
            WHERE g ? 'allowed_user_ids'
        ) THEN
            RAISE EXCEPTION '0024: version 4 still contains allowed_user_ids';
        END IF;
        RETURN;
    END IF;

    SELECT jsonb_agg(g - 'allowed_user_ids' ORDER BY ord)
    INTO rebuilt_grants
    FROM jsonb_array_elements(COALESCE(current_state->'access_grants', '[]'::jsonb))
         WITH ORDINALITY AS entries(g, ord);

    UPDATE teleporter_overlay_state
    SET state =
        (current_state - 'access_grants')
        || jsonb_build_object('version', 4)
        || CASE WHEN current_state ? 'access_grants'
                THEN jsonb_build_object('access_grants', COALESCE(rebuilt_grants, '[]'::jsonb))
                ELSE '{}'::jsonb END
    WHERE id = 1;
END $$;
-- +goose StatementEnd

-- +goose Down
-- 0024 不可逆：v4 已删除按用户限制。恢复到旧版中心请使用升级前备份，
-- 不要在旧模型中静默放宽为当前网络成员。
-- +goose StatementBegin
DO $$
BEGIN
    RAISE EXCEPTION '0024 down: per-user access grants were removed in v4; restore the pre-upgrade backup';
END $$;
-- +goose StatementEnd
