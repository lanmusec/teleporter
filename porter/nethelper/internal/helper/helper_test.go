package helper

import (
	"crypto/sha256"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
)

func shortSocketPath(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "tph-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return filepath.Join(dir, "conduit.sock")
}

func TestHelloProtocol(t *testing.T) {
	sum := sha256.Sum256([]byte("token"))
	srv, err := New(Config{
		StateDir: t.TempDir(), ConduitPath: shortSocketPath(t), TokenHash: sum[:],
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(map[string]string{"protocol_version": "2.0"})
	if rerr := srv.handleHello(raw); rerr == nil || rerr.Code != "protocol_mismatch" {
		t.Fatalf("mismatch = %+v", rerr)
	}
	raw, _ = json.Marshal(map[string]string{"protocol_version": "1.0"})
	if rerr := srv.handleHello(raw); rerr != nil {
		t.Fatalf("hello = %+v", rerr)
	}
	if !srv.verifyToken("token") {
		t.Fatal("valid token rejected")
	}
	if srv.verifyToken("wrong") || srv.verifyToken("") {
		t.Fatal("invalid token accepted")
	}
}

func TestStatusInactive(t *testing.T) {
	sum := sha256.Sum256([]byte("token"))
	srv, err := New(Config{StateDir: t.TempDir(), ConduitPath: shortSocketPath(t), TokenHash: sum[:],
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	st := srv.status()
	if st.State != "inactive" {
		t.Fatalf("status = %+v", st)
	}
}
