//go:build windows

package helper

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/lanmusec/teleporter/porter/engine/rpc"
	"github.com/lanmusec/teleporter/shared/helperapi"
	"github.com/lanmusec/teleporter/shared/localipc"
	"github.com/lanmusec/teleporter/shared/netconduit"
)

// TestPrivilegedHelperRPCCapture drives a real Wintun capture through the helper
// control pipe and conduit. It is skipped unless TPORTER_PRIVILEGED_TEST=1.
func TestPrivilegedHelperRPCCapture(t *testing.T) {
	if os.Getenv("TPORTER_PRIVILEGED_TEST") != "1" {
		t.Skip("set TPORTER_PRIVILEGED_TEST=1 in an elevated shell to run")
	}
	dll := os.Getenv("TPORTER_WINTUN_DLL")
	if dll == "" {
		t.Skip("set TPORTER_WINTUN_DLL to the verified wintun.dll")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if raw, err := os.ReadFile(dll); err != nil {
		t.Fatal(err)
	} else if err := os.WriteFile(filepath.Join(filepath.Dir(exe), "wintun.dll"), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := RequirePrivileges(); err != nil {
		t.Fatal(err)
	}

	var suffix [8]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		t.Fatal(err)
	}
	suffixHex := hex.EncodeToString(suffix[:])
	tunName := "tpr" + hex.EncodeToString(suffix[:4])
	controlEndpoint := fmt.Sprintf(`\\.\pipe\tporter-rpc-control-%s`, suffixHex)
	conduitBase := fmt.Sprintf(`\\.\pipe\tporter-rpc-conduit-%s`, suffixHex)
	token := "test-token-0123456789abcdef0123456789abcdef"
	sum := sha256.Sum256([]byte(token))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ln, err := ListenControl(controlEndpoint, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(Config{
		StateDir: t.TempDir(), ConduitPath: conduitBase, TokenHash: sum[:],
		Version: "test", Platform: "windows",
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Recover(ctx); err != nil {
		t.Fatal(err)
	}
	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.Serve(ctx, ln) }()
	t.Cleanup(func() {
		cancel()
		_ = ln.Close()
		srv.Shutdown()
		<-serveErr
		_ = cleanupOwned(tunName, "198.51.99.9", []string{"198.51.100.0/24"}, nil)
	})

	control, err := localipc.Dial(controlEndpoint, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer control.Close()
	reader := rpc.NewReader(control)
	writer := rpc.NewWriter(control)
	call := func(id uint64, method string, params, result any) {
		t.Helper()
		if err := writer.WriteRequest(id, method, params); err != nil {
			t.Fatal(err)
		}
		for {
			msg, err := reader.Read()
			if err != nil {
				t.Fatal(err)
			}
			if msg.ID != id || msg.Kind != rpc.KindResponse {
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
	call(1, "hello", helperapi.HelloParams{ProtocolVersion: helperapi.ProtocolVersion, AppVersion: "test"}, &hello)
	if hello.Platform != "windows" || hello.ProtocolVersion != helperapi.ProtocolVersion {
		t.Fatalf("hello = %+v", hello)
	}

	// Put a conflicting /32 on the default-route interface to prove fallback.
	conflictPrefix := netip.MustParsePrefix("203.0.113.10/32")
	conflictLUID, _, conflictInstalled := addConflictRoute(t, conflictPrefix)
	if conflictInstalled {
		defer func() { _ = deleteForwardRoute(conflictLUID, conflictPrefix) }()
	}

	vip := netip.MustParseAddr("198.51.99.9")
	virtualOne := netip.MustParseAddr("198.51.100.10")
	virtualTwo := netip.MustParseAddr("198.51.100.11")
	var started helperapi.StartResult
	call(2, "start", helperapi.StartRequest{
		VirtualIP: vip.String(), Routes: []string{"198.51.100.0/24"}, TunName: tunName, MTU: 1350,
		AccessGrants: []helperapi.AccessGrantRoutePlan{
			{AccessGrantID: 1, NetworkUID: 1, VirtualAddress: virtualOne.String(), RealAddress: "192.0.2.10"},
			{AccessGrantID: 2, NetworkUID: 1, VirtualAddress: virtualTwo.String(), RealAddress: conflictPrefix.Addr().String()},
		},
	}, &started)
	if started.Interface != tunName || started.Conduit == "" || started.Token == "" {
		t.Fatalf("start = %+v", started)
	}
	if len(started.AccessGrants) != 2 {
		t.Fatalf("access grants = %+v", started.AccessGrants)
	}
	if started.AccessGrants[0].AccessMode != helperapi.AccessModeReal {
		t.Fatalf("grant 1 = %+v, want real", started.AccessGrants[0])
	}
	if conflictInstalled {
		if started.AccessGrants[1].AccessMode != helperapi.AccessModeVirtual ||
			started.AccessGrants[1].RouteState != helperapi.RouteStateFallback ||
			started.AccessGrants[1].Reason != "local_route_conflict" {
			t.Fatalf("grant 2 = %+v, want conflict fallback", started.AccessGrants[1])
		}
	}
	if !addressPresent(startedLUID(t, tunName), vip) {
		t.Fatal("virtual IP was not assigned")
	}
	if !routePresent(startedLUID(t, tunName), netip.MustParsePrefix("198.51.100.0/24")) {
		t.Fatal("overlay route was not installed")
	}

	conduit, err := netconduit.Dial(started.Conduit, started.Token, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conduit.Close()

	udpConn, err := net.DialUDP("udp4",
		&net.UDPAddr{IP: vip.AsSlice(), Port: 0},
		&net.UDPAddr{IP: netip.MustParseAddr("198.51.100.20").AsSlice(), Port: 9})
	if err != nil {
		t.Fatal(err)
	}
	defer udpConn.Close()
	if _, err := udpConn.Write([]byte("outbound")); err != nil {
		t.Fatal(err)
	}
	_ = conduit.SetReadDeadline(time.Now().Add(5 * time.Second))
	packet, err := conduit.ReadPacket()
	if err != nil {
		t.Fatalf("read outbound packet: %v", err)
	}
	if len(packet) < 20 || packet[12] != vip.As4()[0] || packet[16] != 198 || packet[17] != 51 || packet[18] != 100 || packet[19] != 20 {
		t.Fatalf("unexpected outbound packet: %x", packet)
	}
	t.Logf("captured outbound UDP packet %d bytes", len(packet))

	listener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: vip.AsSlice(), Port: 9999})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	reply := buildUDPPacket(netip.MustParseAddr("198.51.100.20"), vip, 9, 9999, []byte("inbound"))
	if err := conduit.WritePacket(reply); err != nil {
		t.Fatal(err)
	}
	_ = listener.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 64)
	if n, _, err := listener.ReadFromUDP(buf); err == nil {
		t.Logf("Windows stack received injected UDP payload %q", buf[:n])
	} else {
		t.Logf("injected UDP payload not observed by the Windows stack: %v", err)
	}

	var status helperapi.Status
	call(3, "status", nil, &status)
	if status.State != "active" || status.PacketsUp == 0 || status.PacketsDown == 0 {
		t.Fatalf("status = %+v", status)
	}
	var stopped helperapi.Status
	call(4, "stop", nil, &stopped)
	if stopped.State != "inactive" {
		t.Fatalf("after stop = %+v", stopped)
	}
	deadline := time.Now().Add(3 * time.Second)
	var lastErr error
	for {
		_, lastErr = interfaceByAlias(tunName)
		if isNotFound(lastErr) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("adapter still present after stop: %v", lastErr)
		}
		time.Sleep(100 * time.Millisecond)
	}
	_ = conduit.Close()
}

func startedLUID(t *testing.T, name string) uint64 {
	t.Helper()
	info, err := interfaceByAlias(name)
	if err != nil {
		t.Fatal(err)
	}
	return info.LUID
}

func addConflictRoute(t *testing.T, prefix netip.Prefix) (uint64, uint32, bool) {
	t.Helper()
	routes, err := ipRoutes()
	if err != nil {
		t.Logf("list routes: %v", err)
		return 0, 0, false
	}
	for _, route := range routes {
		if route.Prefix.Bits() != 0 {
			continue
		}
		info, err := interfaceByLUID(route.LUID)
		if err != nil {
			continue
		}
		if err := addForwardRoute(info.LUID, info.Index, prefix, 0); err != nil {
			t.Logf("add conflict route: %v", err)
			return 0, 0, false
		}
		return info.LUID, info.Index, true
	}
	t.Log("no default route; conflict fallback will not be asserted")
	return 0, 0, false
}

func buildUDPPacket(src, dst netip.Addr, srcPort, dstPort uint16, payload []byte) []byte {
	packet := make([]byte, 20+8+len(payload))
	packet[0] = 0x45
	binary.BigEndian.PutUint16(packet[2:4], uint16(len(packet)))
	packet[8] = 64
	packet[9] = 17
	copy(packet[12:16], src.AsSlice())
	copy(packet[16:20], dst.AsSlice())
	binary.BigEndian.PutUint16(packet[10:12], ipChecksum(packet[:20]))
	binary.BigEndian.PutUint16(packet[20:22], srcPort)
	binary.BigEndian.PutUint16(packet[22:24], dstPort)
	binary.BigEndian.PutUint16(packet[24:26], uint16(8+len(payload)))
	copy(packet[28:], payload)
	return packet
}

func ipChecksum(header []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(header); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(header[i:]))
	}
	if len(header)%2 != 0 {
		sum += uint32(header[len(header)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}
