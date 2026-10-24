package datapath

import (
	"bytes"
	"io"
	"net/netip"
	"testing"
	"time"

	"github.com/lanmusec/teleporter/porter/nethelper/internal/model"
)

func TestTunnelTCPDirectEgress(t *testing.T) {
	env := newTestEnv(t, nil)
	conn, err := env.client.dialTCP(netip.MustParseAddr("10.1.2.3"), 8080)
	if err != nil {
		t.Fatalf("dial through TUN: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte("hello")); err != nil {
		t.Fatalf("write: %v", err)
	}
	buf := make([]byte, 5)
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if string(buf) != "hello" {
		t.Fatalf("echo = %q, want hello", buf)
	}
	targets := env.socks.tcpTargets()
	if len(targets) != 1 || targets[0] != "10.1.2.3:8080" {
		t.Fatalf("SOCKS targets = %v, want [10.1.2.3:8080]", targets)
	}
	waitFor(t, 2*time.Second, func() bool {
		return env.tunnel.Stats().(Stats).TCPTotal == 1
	})
	_ = conn.Close()
	waitFor(t, 2*time.Second, func() bool {
		return env.tunnel.Stats().(Stats).TCPActive == 0
	})
}

func TestTunnelFakeIPDNSAndTCP(t *testing.T) {
	env := newTestEnv(t, nil)
	fakeIP := env.resolveAOverUDP(t, "svc.egress.internal")
	if !model.FakePool.Contains(fakeIP) {
		t.Fatalf("resolved %s, want a fake IP in %s", fakeIP, model.FakePool)
	}
	if !env.dns.seen("svc.egress.internal") {
		t.Fatalf("upstream DNS did not receive svc.egress.internal")
	}
	conn, err := env.client.dialTCP(fakeIP, 8080)
	if err != nil {
		t.Fatalf("dial fake IP: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte("fake")); err != nil {
		t.Fatalf("write: %v", err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if string(buf) != "fake" {
		t.Fatalf("echo = %q, want fake", buf)
	}
	targets := env.socks.tcpTargets()
	if len(targets) != 1 || targets[0] != "10.1.2.3:8080" {
		t.Fatalf("SOCKS targets = %v, want real egress IP 10.1.2.3:8080", targets)
	}
	if got := env.tunnel.Stats().(Stats).FakeIPs; got == 0 {
		t.Fatalf("fake IP mapping count = 0")
	}
}

func TestTunnelDomainFallback(t *testing.T) {
	env := newTestEnv(t, nil)
	fakeIP := env.resolveAOverUDP(t, "app.corp.lan")
	if !model.FakePool.Contains(fakeIP) {
		t.Fatalf("fallback resolved %s, want a fake IP", fakeIP)
	}
	conn, err := env.client.dialTCP(fakeIP, 8080)
	if err != nil {
		t.Fatalf("dial fallback fake IP: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte("corp")); err != nil {
		t.Fatalf("write: %v", err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	targets := env.socks.tcpTargets()
	if len(targets) != 1 || targets[0] != "app.corp.lan:8080" {
		t.Fatalf("SOCKS targets = %v, want [app.corp.lan:8080]", targets)
	}
}

func TestTunnelRejectsNonEgressTCP(t *testing.T) {
	env := newTestEnv(t, nil)
	conn, err := env.client.dialTCP(netip.MustParseAddr("10.9.9.9"), 80)
	if err == nil {
		_ = conn.Close()
		t.Fatal("dial outside egress unexpectedly succeeded")
	}
	waitFor(t, 2*time.Second, func() bool {
		return env.tunnel.Stats().(Stats).Rejected > 0
	})
	if targets := env.socks.tcpTargets(); len(targets) != 0 {
		t.Fatalf("SOCKS saw rejected targets: %v", targets)
	}
}

func TestTunnelUDPRelay(t *testing.T) {
	env := newTestEnv(t, nil)
	conn, err := env.client.dialUDP(netip.MustParseAddr("10.1.2.4"), 5353)
	if err != nil {
		t.Fatalf("dial UDP through TUN: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatalf("write UDP: %v", err)
	}
	buf := make([]byte, 1024)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("read UDP: %v", err)
	}
	if !bytes.Equal(buf[:n], []byte("ping")) {
		t.Fatalf("UDP echo = %q, want ping", buf[:n])
	}
	targets := env.socks.udpTargets()
	if len(targets) != 1 || targets[0] != "10.1.2.4:5353" {
		t.Fatalf("SOCKS UDP targets = %v, want [10.1.2.4:5353]", targets)
	}
	if got := env.tunnel.Stats().(Stats).UDPTotal; got != 1 {
		t.Fatalf("UDP total = %d, want 1", got)
	}
}

func TestTunnelDNSOverTCP(t *testing.T) {
	env := newTestEnv(t, nil)
	fakeIP := env.resolveAOverTCP(t, "svc.egress.internal")
	if !model.FakePool.Contains(fakeIP) {
		t.Fatalf("resolved %s over TCP, want a fake IP", fakeIP)
	}
	if got := env.tunnel.Stats().(Stats).DNSQueries; got == 0 {
		t.Fatal("DNS query counter = 0")
	}
}

func TestTunnelUpdateInvalidatesFakeMappings(t *testing.T) {
	env := newTestEnv(t, nil)
	fakeIP := env.resolveAOverUDP(t, "svc.egress.internal")
	err := env.tunnel.Update(Config{
		SocksAddr:   env.socks.Addr(),
		Egress:      []netip.Prefix{netip.MustParsePrefix("10.1.3.0/24")},
		UDPEnabled:  true,
		DNSFallback: true,
		UpstreamDNS: []netip.AddrPort{netip.MustParseAddrPort("10.1.3.53:53")},
	})
	if err != nil {
		t.Fatalf("update: %v", err)
	}
	conn, err := env.client.dialTCP(fakeIP, 8080)
	if err == nil {
		_ = conn.Close()
		t.Fatal("stale fake IP unexpectedly connected")
	}
	waitFor(t, 2*time.Second, func() bool {
		return env.tunnel.Stats().(Stats).Rejected > 0
	})
	if targets := env.socks.tcpTargets(); len(targets) != 0 {
		t.Fatalf("SOCKS saw stale fake targets: %v", targets)
	}
}

func TestTunnelLifecycle(t *testing.T) {
	env := newTestEnv(t, nil)
	if err := env.tunnel.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	select {
	case <-env.tunnel.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("tunnel Done did not close")
	}
	if err := env.tunnel.Err(); err != nil {
		t.Fatalf("clean close reported error: %v", err)
	}
}

func waitFor(t *testing.T, timeout time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("condition not met before timeout")
}
