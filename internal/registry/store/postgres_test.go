package store

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"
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
		`TRUNCATE overlink_nodes, overlink_routes, overlink_acl, overlink_networks, overlink_tokens, overlink_known_peers, overlink_node_config, overlink_relay_config, overlink_vnet_segments;
		 UPDATE overlink_meta SET revision = 0`); err != nil {
		t.Fatalf("reset: %v", err)
	}
	testStoreBehavior(t, p)
}

// TestPostgresTokenConsumeAtomic 并发扣减在 PG 侧同样不允许超发。
func TestPostgresTokenConsumeAtomic(t *testing.T) {
	dsn := pgDSN(t)
	ctx := context.Background()

	p, err := NewPostgres(ctx, dsn)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer p.Close()

	if _, err := p.db.ExecContext(ctx, `TRUNCATE overlink_tokens`); err != nil {
		t.Fatalf("reset tokens: %v", err)
	}
	hash := sha256.Sum256([]byte("ol-enr-concurrent-pg"))
	if err := p.CreateToken(ctx, Token{ID: "tok-pg", Network: "net-a", ExpiresAt: time.Now().Add(time.Hour), UsesLeft: 10, CreatedAt: time.Now()}, hash[:]); err != nil {
		t.Fatal(err)
	}
	const workers = 40
	var wg sync.WaitGroup
	var ok int64
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if _, err := p.ConsumeToken(ctx, hash[:], fmt.Sprintf("peer-%d", i), time.Now()); err == nil {
				atomic.AddInt64(&ok, 1)
			}
		}(i)
	}
	wg.Wait()
	if ok != 10 {
		t.Fatalf("successful consumes = %d, want 10", ok)
	}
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
