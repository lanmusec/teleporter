package store

import (
	"context"
	"os"
	"testing"
)

func pgDSN(t *testing.T) string {
	t.Helper()
	dsn := os.Getenv("OVERLINK_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("set OVERLINK_TEST_PG_DSN to run postgres store tests")
	}
	return dsn
}

func TestPostgresStore(t *testing.T) {
	dsn := pgDSN(t)
	ctx := context.Background()

	p, err := NewPostgres(ctx, dsn)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer p.Close()

	if _, err := p.db.ExecContext(ctx,
		`TRUNCATE overlink_nodes, overlink_routes, overlink_acl; UPDATE overlink_meta SET revision = 0`); err != nil {
		t.Fatalf("reset: %v", err)
	}
	testStoreBehavior(t, p)
}

func TestPostgresMigrationsIdempotent(t *testing.T) {
	dsn := pgDSN(t)
	ctx := context.Background()

	p1, err := NewPostgres(ctx, dsn)
	if err != nil {
		t.Fatalf("first open: %v", err)
	}
	p1.Close()

	p2, err := NewPostgres(ctx, dsn)
	if err != nil {
		t.Fatalf("second open (migrations must be idempotent): %v", err)
	}
	p2.Close()
}
