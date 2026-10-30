-- +goose Up
-- 0024: overlay state v3 -> v4.
-- Access grants become network-wide: allowed_user_ids is removed. Network membership is guaranteed by client join credentials,
-- so grants no longer store a user list. Only teleporter_overlay_state.state JSONB changes,
-- not the table schema; array order, revision, and updated_at are preserved.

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
        -- Re-running Up must be idempotent; but leftover legacy fields must not pretend to be migrated.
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
-- 0024 is irreversible: v4 removed per-user restrictions. To roll back to an older center, use the pre-upgrade backup;
-- do not silently widen access to current network members in the old model.
-- +goose StatementBegin
DO $$
BEGIN
    RAISE EXCEPTION '0024 down: per-user access grants were removed in v4; restore the pre-upgrade backup';
END $$;
-- +goose StatementEnd
