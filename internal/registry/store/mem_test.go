package store

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
)

func TestMemStore(t *testing.T) {
	s := NewMem()
	testStoreBehavior(t, s)
	testCappedLimits(t, s)
}

// TestMemCapsConcurrent 验证上限检查与写入在同一锁内，不会并发超限。
func TestMemCapsConcurrent(t *testing.T) {
	s := NewMem()
	ctx := context.Background()
	ownerID, err := s.CreateUser(ctx, User{Username: "conc-owner"})
	if err != nil {
		t.Fatal(err)
	}
	teamID, err := s.CreateTeamWithOwner(ctx, Team{Slug: "conc-team", Name: "Conc"}, ownerID)
	if err != nil {
		t.Fatal(err)
	}
	const limit = 5
	var wg sync.WaitGroup
	var ok int64
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			err := s.CreateNetworkCapped(ctx, Network{ID: fmt.Sprintf("conc-net-%d", i), TeamID: teamID}, limit)
			if err == nil {
				atomic.AddInt64(&ok, 1)
			}
		}(i)
	}
	wg.Wait()
	if ok != limit {
		t.Fatalf("created = %d, want %d", ok, limit)
	}
	if nets, _ := s.ListNetworksByTeam(ctx, teamID); len(nets) != limit {
		t.Fatalf("networks = %d, want %d", len(nets), limit)
	}
}
