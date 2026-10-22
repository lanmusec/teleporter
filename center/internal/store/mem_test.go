package store

import "testing"

func TestMemStore(t *testing.T) {
	testStoreBehavior(t, NewMem())
}

func TestMemLastAdminConcurrent(t *testing.T) {
	testLastAdminConcurrent(t, NewMem())
}
