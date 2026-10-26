package gateway

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestStateCacheAccessGrantVersion(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gateway-state.json")
	original := cachedState{
		PeerID:       "peer-a",
		NetworkUID:   100,
		AccessGrants: []string{"access-grant 1 (192.168.1.10 -> 10.241.0.10)"},
	}
	if err := saveStateCache(path, original); err != nil {
		t.Fatalf("saveStateCache: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var stored map[string]any
	if err := json.Unmarshal(raw, &stored); err != nil {
		t.Fatalf("unmarshal cache: %v", err)
	}
	if stored["version"] != float64(2) {
		t.Fatalf("cache version = %#v, want 2", stored["version"])
	}
	if _, ok := stored["targets"]; ok {
		t.Fatalf("legacy targets key written: %s", raw)
	}
	if grants, ok := stored["access_grants"].([]any); !ok || len(grants) != 1 {
		t.Fatalf("access_grants = %#v", stored["access_grants"])
	}

	loaded, err := loadStateCache(path)
	if err != nil {
		t.Fatalf("loadStateCache: %v", err)
	}
	if len(loaded.AccessGrants) != 1 || loaded.AccessGrants[0] != original.AccessGrants[0] {
		t.Fatalf("loaded access grants = %+v", loaded.AccessGrants)
	}
}

func TestStateCacheRejectsVersion1(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gateway-state.json")
	if err := os.WriteFile(path, []byte(`{"version":1,"targets":["old"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := loadStateCache(path)
	if err == nil || !strings.Contains(err.Error(), "need 2") {
		t.Fatalf("loadStateCache error = %v, want version 2 requirement", err)
	}
}
