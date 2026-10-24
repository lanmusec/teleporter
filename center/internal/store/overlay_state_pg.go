package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

func (p *Postgres) SaveOverlayState(ctx context.Context, revision uint64, state []byte) error {
	_, err := p.db.ExecContext(ctx, `
		INSERT INTO teleporter_overlay_state (id, revision, state, updated_at)
		VALUES (1, $1, $2::jsonb, now())
		ON CONFLICT (id) DO UPDATE SET
			revision = EXCLUDED.revision,
			state = EXCLUDED.state,
			updated_at = now()`, revision, string(state))
	if err != nil {
		return fmt.Errorf("save overlay state: %w", err)
	}
	return nil
}

func (p *Postgres) LoadOverlayState(ctx context.Context) (uint64, []byte, error) {
	var (
		revision uint64
		state    []byte
	)
	err := p.db.QueryRowContext(ctx,
		`SELECT revision, state FROM teleporter_overlay_state WHERE id = 1`).Scan(&revision, &state)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil, ErrNotFound
	}
	if err != nil {
		return 0, nil, fmt.Errorf("load overlay state: %w", err)
	}
	return revision, state, nil
}
