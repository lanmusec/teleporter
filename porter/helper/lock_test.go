package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestInstanceLockExcludesSecondHolder(t *testing.T) {
	dir := t.TempDir()

	first, err := acquireInstanceLock(dir)
	if err != nil {
		t.Fatalf("acquire first lock: %v", err)
	}
	defer first.Close()

	second, err := acquireInstanceLock(dir)
	if err == nil {
		_ = second.Close()
		t.Fatal("second lock acquisition unexpectedly succeeded")
	}

	if err := first.Close(); err != nil {
		t.Fatalf("release first lock: %v", err)
	}

	third, err := acquireInstanceLock(dir)
	if err != nil {
		t.Fatalf("acquire lock after release: %v", err)
	}
	_ = third.Close()

	if _, err := os.Stat(filepath.Join(dir, "helper.lock")); err != nil {
		t.Fatalf("lock file missing: %v", err)
	}
}
