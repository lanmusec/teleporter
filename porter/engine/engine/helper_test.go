package engine

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lanmusec/teleporter/porter/engine/rpc"
	"github.com/lanmusec/teleporter/shared/helperapi"
)

// startFakeHelper answers one hello with the supplied result and reports whether
// the engine sent a start request afterwards.
func startFakeHelper(t *testing.T, sock string, result helperapi.HelloResult) <-chan struct{} {
	t.Helper()
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	started := make(chan struct{}, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		reader := rpc.NewReader(conn)
		writer := rpc.NewWriter(conn)
		msg, err := reader.Read()
		if err != nil {
			return
		}
		var hello helperapi.HelloParams
		_ = json.Unmarshal(msg.Params, &hello)
		if hello.ProtocolVersion != helperapi.ProtocolVersion {
			_ = writer.WriteError(msg.ID, "protocol_mismatch", "test helper needs 1.2")
			return
		}
		_ = writer.WriteResponse(msg.ID, result)
		_ = conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		if msg, err := reader.Read(); err == nil && msg.Method == "start" {
			started <- struct{}{}
			_ = writer.WriteError(msg.ID, "start_failed", "unexpected start")
		}
	}()
	return started
}

func TestCreateHelperCaptureRejectsLegacyHelper(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "tph-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "helper.sock")
	started := startFakeHelper(t, sock, helperapi.HelloResult{
		ProtocolVersion: "1.0", Version: "old", Platform: "linux",
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err = createHelperCapture(ctx, Settings{HelperSocket: sock, HelperToken: "token"},
		"10.240.0.9", []string{"10.241.1.0/24"}, []helperapi.AccessGrantRoutePlan{{
			AccessGrantID: 1, NetworkUID: 7, VirtualAddress: "10.241.1.90", RealAddress: "192.168.1.10",
		}})
	if err == nil || !strings.Contains(err.Error(), "not supported") {
		t.Fatalf("err = %v, want explicit protocol rejection", err)
	}
	select {
	case <-started:
		t.Fatal("legacy helper received start")
	default:
	}
}

func TestCreateHelperCaptureRequiresAccessGrantCapability(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "tph-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "helper.sock")
	started := startFakeHelper(t, sock, helperapi.HelloResult{
		ProtocolVersion: helperapi.ProtocolVersion, Version: "new", Platform: "linux",
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err = createHelperCapture(ctx, Settings{HelperSocket: sock, HelperToken: "token"},
		"10.240.0.9", []string{"10.241.1.0/24"}, nil)
	if err == nil || !strings.Contains(err.Error(), "access-grant-routes-v1") {
		t.Fatalf("err = %v, want missing capability error", err)
	}
	select {
	case <-started:
		t.Fatal("helper without access-grant support received start")
	default:
	}
}
