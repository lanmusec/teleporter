-- +goose Up
-- T2: TOTP recovery codes (hashes only, single use); drop the meta admin password column left over from T1.
--
-- Recovery codes use (user_id, code_hash) as the primary key: SetUserRecoveryCodes replaces them all (delete then insert),
-- and ConsumeRecoveryCode consumes a code atomically once, conditioned on used_at IS NULL. Only sha256 is stored, never plaintext.

CREATE TABLE teleporter_user_recovery_codes (
    user_id   BIGINT NOT NULL REFERENCES teleporter_users (id) ON DELETE CASCADE,
    code_hash BYTEA NOT NULL,
    used_at   TIMESTAMPTZ,
    PRIMARY KEY (user_id, code_hash)
);

-- 0010 kept this column only for the T1 first-start bootstrap fallback; from T2 on, admin identity lives in the users table
-- and is no longer needed. Bootstrap tolerates the missing column (returns an empty hash).
ALTER TABLE teleporter_meta DROP COLUMN IF EXISTS admin_password_hash;

-- Team audit paginates by descending id (ListTeamAudit: WHERE team_id=? AND id<? ORDER BY id DESC).
CREATE INDEX teleporter_audit_team_id_id ON teleporter_audit (team_id, id DESC);

-- +goose Down
-- Best-effort restore: recreate the meta column (old value is unrecoverable; default empty) and the recovery-code table.
DROP INDEX IF EXISTS teleporter_audit_team_id_id;
ALTER TABLE teleporter_meta ADD COLUMN IF NOT EXISTS admin_password_hash TEXT NOT NULL DEFAULT '';
DROP TABLE IF EXISTS teleporter_user_recovery_codes;
