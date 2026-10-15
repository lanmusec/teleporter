package store

import "testing"

func TestMemStore(t *testing.T) {
	testStoreBehavior(t, NewMem())
}
