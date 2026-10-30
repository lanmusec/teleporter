package sharedstate

import "context"

// Lock is the cross-instance mutex for background tasks (daily cleanup of
// unverified accounts): TryLock reports whether it was acquired; the holder must
// Unlock when done. Instances that fail to acquire the lock skip the round.
type Lock interface {
	TryLock(ctx context.Context) (bool, error)
	Unlock(ctx context.Context) error
}

// NoopLock is for single-instance in-memory storage (nothing to share; always acquires).
type NoopLock struct{}

func (NoopLock) TryLock(context.Context) (bool, error) { return true, nil }
func (NoopLock) Unlock(context.Context) error          { return nil }
