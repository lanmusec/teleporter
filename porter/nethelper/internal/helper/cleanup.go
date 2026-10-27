package helper

// CleanupState removes capture resources recorded in stateDir's journal without
// a running server. Service uninstall uses it to remove a capture left behind
// by a crashed service. It is safe to call when no journal exists.
func CleanupState(stateDir string) error {
	store := newJournalStore(stateDir)
	j, err := store.load()
	if err != nil {
		return err
	}
	if j == nil {
		return nil
	}
	if err := cleanupOwned(j.Interface, j.VirtualIP, j.Routes, j.AccessGrantRoutes); err != nil {
		return err
	}
	removeSocketIfOwned(j.Conduit)
	return store.clear()
}
