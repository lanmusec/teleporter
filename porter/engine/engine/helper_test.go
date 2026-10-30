package engine

import (
	"context"
	"encoding/json"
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
	ln := listenHelperEndpoint(t, sock)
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
	sock := helperTestEndpoint(t)
	started := startFakeHelper(t, sock, helperapi.HelloResult{
		ProtocolVersion: "1.0", Version: "old", Platform: "linux",
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := createHelperCapture(ctx, Settings{HelperSocket: sock, HelperToken: "token"},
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
	sock := helperTestEndpoint(t)
	started := startFakeHelper(t, sock, helperapi.HelloResult{
		ProtocolVersion: helperapi.ProtocolVersion, Version: "new", Platform: "linux",
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := createHelperCapture(ctx, Settings{HelperSocket: sock, HelperToken: "token"},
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

func TestPreflightHelperSkipsWithoutSocket(t *testing.T) {
	if err := preflightHelper(context.Background(), Settings{}); err != nil {
		t.Fatalf("preflight without helper socket = %v, want nil", err)
	}
}

func TestPreflightHelperAcceptsCompatibleHelper(t *testing.T) {
	sock := helperTestEndpoint(t)
	started := startFakeHelper(t, sock, helperapi.HelloResult{
		ProtocolVersion: helperapi.ProtocolVersion, Version: "new", Platform: "linux",
		Capabilities: []string{helperapi.CapabilityAccessGrantRoutesV1},
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := preflightHelper(ctx, Settings{HelperSocket: sock, HelperToken: "token"}); err != nil {
		t.Fatalf("preflight = %v, want nil", err)
	}
	select {
	case <-started:
		t.Fatal("preflight sent start")
	default:
	}
}

func TestPreflightHelperRejectsUnreachableSocket(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err := preflightHelper(ctx, Settings{HelperSocket: helperTestEndpoint(t), HelperToken: "token"})
	if err == nil || !strings.Contains(err.Error(), "net-helper") {
		t.Fatalf("err = %v, want net-helper dial error", err)
	}
}

func TestPreflightHelperRejectsLegacyProtocol(t *testing.T) {
	sock := helperTestEndpoint(t)
	startFakeHelper(t, sock, helperapi.HelloResult{
		ProtocolVersion: "1.0", Version: "old", Platform: "linux",
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err := preflightHelper(ctx, Settings{HelperSocket: sock, HelperToken: "token"})
	if err == nil || !strings.Contains(err.Error(), "not supported") {
		t.Fatalf("err = %v, want protocol rejection", err)
	}
}

func TestPreflightHelperRequiresAccessGrantCapability(t *testing.T) {
	sock := helperTestEndpoint(t)
	startFakeHelper(t, sock, helperapi.HelloResult{
		ProtocolVersion: helperapi.ProtocolVersion, Version: "new", Platform: "linux",
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err := preflightHelper(ctx, Settings{HelperSocket: sock, HelperToken: "token"})
	if err == nil || !strings.Contains(err.Error(), "access-grant-routes-v1") {
		t.Fatalf("err = %v, want missing capability error", err)
	}
}

func TestPreflightHelperHonorsContextDeadline(t *testing.T) {
	sock := helperTestEndpoint(t)
	ln := listenHelperEndpoint(t, sock)
	t.Cleanup(func() { _ = ln.Close() })
	done := make(chan struct{})
	t.Cleanup(func() { close(done) })
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		<-done
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	err := preflightHelper(ctx, Settings{HelperSocket: sock, HelperToken: "token"})
	if err == nil {
		t.Fatal("preflight = nil, want timeout error")
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("preflight took %v, want a bounded failure", elapsed)
	}
}
