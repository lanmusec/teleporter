package gateway

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

type cachedState struct {
	Version        int       `json:"version"`
	PeerID         string    `json:"peer_id"`
	NetworkUID     uint64    `json:"network_uid"`
	Network        string    `json:"network"`
	Region         string    `json:"region"`
	RealPrefixes   []string  `json:"real_prefixes"`
	Mappings       []string  `json:"mappings"`
	AccessGrants   []string  `json:"access_grants,omitempty"`
	Relays         []string  `json:"relays"`
	Capabilities   []string  `json:"capabilities,omitempty"`
	SiteMesh       bool      `json:"site_mesh,omitempty"`
	Sites          []string  `json:"sites,omitempty"`
	PolicyRevision uint64    `json:"policy_revision"`
	UpdatedAt      time.Time `json:"updated_at"`
}

func saveStateCache(path string, st cachedState) error {
	if path == "" {
		return errors.New("empty state cache path")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return fmt.Errorf("create state dir: %w", err)
	}
	if st.Version == 0 {
		st.Version = 2
	}
	st.UpdatedAt = time.Now().UTC()
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func loadStateCache(path string) (cachedState, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return cachedState{}, err
	}
	var st cachedState
	if err := json.Unmarshal(b, &st); err != nil {
		return cachedState{}, err
	}
	if st.Version != 2 {
		return cachedState{}, fmt.Errorf("unsupported state cache version %d (need 2)", st.Version)
	}
	return st, nil
}
