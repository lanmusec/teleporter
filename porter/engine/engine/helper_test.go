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

// TestCreateHelperCaptureFallsBackToLegacyHelper verifies that a helper which
// predates protocol 1.1 triggers a fresh connection with a 1.0 hello and never
// receives target route plans.
func TestCreateHelperCaptureFallsBackToLegacyHelper(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "tph-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "helper.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	hellos := make(chan string, 2)
	startPlans := make(chan int, 1)
	go func() {
		for i := 0; i < 2; i++ {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				reader := rpc.NewReader(conn)
				writer := rpc.NewWriter(conn)
				msg, err := reader.Read()
				if err != nil {
					return
				}
				var hello helperapi.HelloParams
				_ = json.Unmarshal(msg.Params, &hello)
				hellos <- hello.ProtocolVersion
				if hello.ProtocolVersion != helperapi.LegacyProtocolVersion {
					_ = writer.WriteError(msg.ID, "protocol_mismatch", "legacy helper only supports 1.0")
					return
				}
				_ = writer.WriteResponse(msg.ID, helperapi.HelloResult{
					ProtocolVersion: helperapi.LegacyProtocolVersion, Version: "old", Platform: "linux",
				})
				msg, err = reader.Read()
				if err != nil || msg.Method != "start" {
					return
				}
				var req helperapi.StartRequest
				_ = json.Unmarshal(msg.Params, &req)
				startPlans <- len(req.Targets)
				_ = writer.WriteError(msg.ID, "start_failed", "legacy start rejected")
			}(conn)
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err = createHelperCapture(ctx, Settings{HelperSocket: sock, HelperToken: "token"},
		"10.240.0.9", []string{"10.241.1.0/24"}, []helperapi.TargetRoutePlan{{
			TargetID: 1, NetworkUID: 7, VirtualAddress: "10.241.1.90", RealAddress: "192.168.1.10",
		}})
	if err == nil || !strings.Contains(err.Error(), "legacy start rejected") {
		t.Fatalf("err = %v", err)
	}
	first, second := <-hellos, <-hellos
	if first != helperapi.ProtocolVersion || second != helperapi.LegacyProtocolVersion {
		t.Fatalf("hellos = %q, %q", first, second)
	}
	select {
	case n := <-startPlans:
		if n != 0 {
			t.Fatalf("legacy helper received %d target plans", n)
		}
	default:
		t.Fatal("legacy helper did not receive start")
	}
}
