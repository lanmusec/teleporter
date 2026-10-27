//go:build windows

package winsvc

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestVerifyInstallSource(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "tporter-net-helper.exe"), []byte("helper"), 0o600); err != nil {
		t.Fatal(err)
	}
	dll := []byte("wintun")
	if err := os.WriteFile(filepath.Join(dir, "wintun.dll"), dll, 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(dll)
	meta := wintunMeta{Version: "0.14.1", Arch: runtime.GOARCH, SHA256: hex.EncodeToString(sum[:])}
	raw, _ := json.Marshal(meta)
	if err := os.WriteFile(filepath.Join(dir, "wintun.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := verifyInstallSource(dir); err != nil {
		t.Fatalf("valid source rejected: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "wintun.dll"), []byte("tampered"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := verifyInstallSource(dir); err == nil {
		t.Fatal("tampered DLL accepted")
	}
}
