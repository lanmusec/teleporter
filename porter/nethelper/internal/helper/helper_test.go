package helper

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
	"time"

	"github.com/lanmusec/teleporter/shared/helperapi"
)

func testEndpoint(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		return fmt.Sprintf(`\\.\pipe\tporter-helper-test-%d-%d`, os.Getpid(), time.Now().UnixNano())
	}
	return filepath.Join(t.TempDir(), "conduit.sock")
}

func TestHelloProtocol(t *testing.T) {
	sum := sha256.Sum256([]byte("token"))
	srv, err := New(Config{
		StateDir: t.TempDir(), ConduitPath: testEndpoint(t), TokenHash: sum[:],
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(map[string]string{"protocol_version": "2.0"})
	if _, rerr := srv.handleHello(raw); rerr == nil || rerr.Code != "protocol_mismatch" {
		t.Fatalf("mismatch = %+v", rerr)
	}
	for _, legacy := range []string{"1.0", "1.1"} {
		raw, _ = json.Marshal(map[string]string{"protocol_version": legacy})
		if _, rerr := srv.handleHello(raw); rerr == nil || rerr.Code != "protocol_mismatch" {
			t.Fatalf("legacy hello %s = %+v, want protocol_mismatch", legacy, rerr)
		}
	}
	raw, _ = json.Marshal(map[string]string{"protocol_version": helperapi.ProtocolVersion})
	hello, rerr := srv.handleHello(raw)
	if rerr != nil || hello.ProtocolVersion != helperapi.ProtocolVersion || !slices.Contains(hello.Capabilities, helperapi.CapabilityAccessGrantRoutesV1) {
		t.Fatalf("current hello = %+v, %+v", hello, rerr)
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
	srv, err := New(Config{StateDir: t.TempDir(), ConduitPath: testEndpoint(t), TokenHash: sum[:],
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	st := srv.status()
	if st.State != "inactive" {
		t.Fatalf("status = %+v", st)
	}
}
