package registry

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/lanmusec/teleporter/internal/registry/store"
)

func TestCleanupUnverifiedUsers(t *testing.T) {
	st := store.NewMem()
	ctx := context.Background()
	log := testLogger()
	old := time.Now().Add(-8 * 24 * time.Hour)

	// 超期未验证：连同个人团队删除。
	uid, _, err := st.CreateUserWithTeamOwner(ctx, store.User{
		Username: "old-unverified", CreatedAt: old,
	}, store.Team{Slug: "old-personal", Name: "old", Kind: store.TeamPersonal})
	if err != nil {
		t.Fatal(err)
	}
	// 超期但已验证：保留。
	vid, _, err := st.CreateUserWithTeamOwner(ctx, store.User{
		Username: "old-verified", EmailVerified: true, CreatedAt: old,
	}, store.Team{Slug: "verified-personal", Name: "verified", Kind: store.TeamPersonal})
	if err != nil {
		t.Fatal(err)
	}
	// 超期未验证但仍是非个人团队 owner：跳过（避免无 owner 团队）。
	oid, _, err := st.CreateUserWithTeamOwner(ctx, store.User{
		Username: "org-owner", CreatedAt: old,
	}, store.Team{Slug: "org-team", Name: "org", Kind: store.TeamOrg})
	if err != nil {
		t.Fatal(err)
	}
	// 新注册未验证：保留。
	rid, err := st.CreateUser(ctx, store.User{Username: "recent-unverified"})
	if err != nil {
		t.Fatal(err)
	}

	n, err := cleanupUnverifiedUsers(ctx, st, log)
	if err != nil {
		t.Fatalf("cleanup: %v", err)
	}
	if n != 1 {
		t.Fatalf("cleanup count = %d, want 1", n)
	}
	if _, err := st.GetUserByID(ctx, uid); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("old unverified user still exists: %v", err)
	}
	for _, id := range []uint64{vid, oid, rid} {
		if _, err := st.GetUserByID(ctx, id); err != nil {
			t.Fatalf("user %d should be kept: %v", id, err)
		}
	}
	// 幂等：再次清理 0。
	if n, err := cleanupUnverifiedUsers(ctx, st, log); err != nil || n != 0 {
		t.Fatalf("second cleanup = %d, %v", n, err)
	}
}
