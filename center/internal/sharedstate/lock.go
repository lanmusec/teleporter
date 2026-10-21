package sharedstate

import "context"

// Lock 是后台任务（每日未验证账号清理）的跨实例互斥：TryLock 返回是否
// 获得；持锁方必须在结束后 Unlock。未获得锁的实例跳过本轮。
type Lock interface {
	TryLock(ctx context.Context) (bool, error)
	Unlock(ctx context.Context) error
}

// NoopLock 用于单实例内存存储（无可共享资源，总是获得锁）。
type NoopLock struct{}

func (NoopLock) TryLock(context.Context) (bool, error) { return true, nil }
func (NoopLock) Unlock(context.Context) error          { return nil }
