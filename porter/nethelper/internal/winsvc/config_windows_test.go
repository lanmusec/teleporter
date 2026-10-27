//go:build windows

package winsvc

import (
	"os"
	"path/filepath"
	"testing"
)

func TestUpdateAllowedSIDs(t *testing.T) {
	sidOne := "S-1-5-21-1-2-3-1001"
	sidTwo := "S-1-5-21-1-2-3-1002"
	out, err := UpdateAllowedSIDs([]string{sidOne}, []string{sidOne, sidTwo}, []string{sidOne})
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 1 || out[0] != sidTwo {
		t.Fatalf("allowed SIDs = %v", out)
	}
	if _, err := UpdateAllowedSIDs(nil, []string{"not-a-sid"}, nil); err == nil {
		t.Fatal("invalid SID accepted")
	}
}

func TestServiceConfigRoundTrip(t *testing.T) {
	root := t.TempDir()
	if err := secureDir(root); err != nil {
		t.Skipf("cannot apply directory DACL in this environment: %v", err)
	}
	cfg := DefaultServiceConfig()
	cfg.AllowedSIDs = []string{"S-1-5-18"}
	cfg.ControlPipe = `\\.\pipe\test-control`
	cfg.ConduitBase = `\\.\pipe\test-conduit`
	if err := SaveServiceConfig(root, cfg); err != nil {
		t.Fatalf("save: %v", err)
	}
	loaded, err := LoadServiceConfig(root)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if loaded.ControlPipe != cfg.ControlPipe || loaded.ConduitBase != cfg.ConduitBase || len(loaded.AllowedSIDs) != 1 || loaded.AllowedSIDs[0] != "S-1-5-18" {
		t.Fatalf("loaded = %+v", loaded)
	}
	if _, err := os.Stat(filepath.Join(root, "service.json")); err != nil {
		t.Fatal(err)
	}
}
