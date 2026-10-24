package store

import "context"

func (m *Mem) SaveOverlayState(_ context.Context, revision uint64, state []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.overlayState = append([]byte{}, state...)
	m.overlayRevision = revision
	return nil
}

func (m *Mem) LoadOverlayState(_ context.Context) (uint64, []byte, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.overlayState == nil {
		return 0, nil, ErrNotFound
	}
	return m.overlayRevision, append([]byte{}, m.overlayState...), nil
}
