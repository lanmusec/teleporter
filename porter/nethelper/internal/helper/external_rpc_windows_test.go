//go:build windows

package helper

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/lanmusec/teleporter/porter/engine/rpc"
	"github.com/lanmusec/teleporter/shared/helperapi"
	"github.com/lanmusec/teleporter/shared/localipc"
)

// TestExternalHelperCapture drives an already-installed helper service through
// its control pipe. Set TPORTER_EXTERNAL_HELPER to the pipe path.
func TestExternalHelperCapture(t *testing.T) {
	endpoint := os.Getenv("TPORTER_EXTERNAL_HELPER")
	if endpoint == "" {
		t.Skip("set TPORTER_EXTERNAL_HELPER to an installed helper control pipe")
	}
	var suffix [4]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		t.Fatal(err)
	}
	tunName := "tpe" + hex.EncodeToString(suffix[:])
	conn, err := localipc.Dial(endpoint, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	reader := rpc.NewReader(conn)
	writer := rpc.NewWriter(conn)
	nextID := uint64(0)
	call := func(method string, params, result any) {
		t.Helper()
		nextID++
		id := nextID
		if err := writer.WriteRequest(id, method, params); err != nil {
			t.Fatal(err)
		}
		for {
			msg, err := reader.Read()
			if err != nil {
				t.Fatal(err)
			}
			if msg.Kind != rpc.KindResponse || msg.ID != id {
				continue
			}
			if msg.Error != nil {
				t.Fatalf("%s: %s: %s", method, msg.Error.Code, msg.Error.Message)
			}
			if result != nil {
				if err := json.Unmarshal(msg.Result, result); err != nil {
					t.Fatal(err)
				}
			}
			return
		}
	}
	var hello helperapi.HelloResult
	call("hello", helperapi.HelloParams{ProtocolVersion: helperapi.ProtocolVersion, AppVersion: "smoke"}, &hello)
	if hello.Platform != "windows" {
		t.Fatalf("hello = %+v", hello)
	}
	vip := "198.51.97.9"
	var started helperapi.StartResult
	call("start", helperapi.StartRequest{
		VirtualIP: vip, Routes: []string{"198.51.98.0/24"}, TunName: tunName, MTU: 1350,
	}, &started)
	if started.Interface != tunName || started.Conduit == "" || started.Token == "" {
		t.Fatalf("start = %+v", started)
	}
	t.Cleanup(func() {
		_ = cleanupOwned(tunName, vip, []string{"198.51.98.0/24"}, nil)
	})
	if _, err := interfaceByAlias(tunName); err != nil {
		t.Fatalf("adapter missing after service start: %v", err)
	}
	var status helperapi.Status
	call("status", nil, &status)
	if status.State != "active" || status.Interface != tunName {
		t.Fatalf("status = %+v", status)
	}
	call("stop", nil, &status)
	if status.State != "inactive" {
		t.Fatalf("after stop = %+v", status)
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		_, err := interfaceByAlias(tunName)
		if isNotFound(err) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("adapter still present after service stop: %v", err)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// TestExternalHelperHold starts a capture and holds it for TPORTER_HOLD_MS so
// windows-smoke.ps1 can kill the service and verify journal recovery. It
// intentionally does not clean up in-process: the restarted service must do it.
func TestExternalHelperHold(t *testing.T) {
	endpoint := os.Getenv("TPORTER_EXTERNAL_HELPER")
	holdText := os.Getenv("TPORTER_HOLD_MS")
	if endpoint == "" || holdText == "" {
		t.Skip("set TPORTER_EXTERNAL_HELPER and TPORTER_HOLD_MS")
	}
	holdMs, err := strconv.Atoi(holdText)
	if err != nil || holdMs <= 0 {
		t.Fatalf("invalid TPORTER_HOLD_MS %q", holdText)
	}
	tunName := os.Getenv("TPORTER_HOLD_TUN")
	if tunName == "" {
		tunName = "tpsmoke"
	}
	vip := "198.51.95.9"
	route := "198.51.96.0/24"
	conn, err := localipc.Dial(endpoint, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	reader := rpc.NewReader(conn)
	writer := rpc.NewWriter(conn)
	call := func(id uint64, method string, params, result any) error {
		if err := writer.WriteRequest(id, method, params); err != nil {
			return err
		}
		for {
			msg, err := reader.Read()
			if err != nil {
				return err
			}
			if msg.Kind != rpc.KindResponse || msg.ID != id {
				continue
			}
			if msg.Error != nil {
				return fmt.Errorf("%s: %s", msg.Error.Code, msg.Error.Message)
			}
			if result != nil {
				return json.Unmarshal(msg.Result, result)
			}
			return nil
		}
	}
	var hello helperapi.HelloResult
	if err := call(1, "hello", helperapi.HelloParams{ProtocolVersion: helperapi.ProtocolVersion, AppVersion: "smoke"}, &hello); err != nil {
		t.Fatal(err)
	}
	var started helperapi.StartResult
	if err := call(2, "start", helperapi.StartRequest{
		VirtualIP: vip, Routes: []string{route}, TunName: tunName, MTU: 1350,
	}, &started); err != nil {
		t.Fatal(err)
	}
	if started.Interface != tunName {
		t.Fatalf("start = %+v", started)
	}
	fmt.Printf("HOLD_READY tun=%s vip=%s route=%s\n", tunName, vip, route)
	t.Logf("HOLD_READY tun=%s vip=%s route=%s", tunName, vip, route)
	time.Sleep(time.Duration(holdMs) * time.Millisecond)
	// If the service was killed, this fails; that is expected and the restarted
	// service performs cleanup from its journal.
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	_ = call(3, "stop", nil, nil)
}
