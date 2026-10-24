package dnsproxy

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

func dnsResponse(query []byte, truncated bool, wrongID bool) []byte {
	resp := append([]byte(nil), query...)
	if wrongID {
		resp[0], resp[1] = 0xff, 0xff
	}
	resp[2] |= 0x80 // QR
	resp[3] |= 0x80 // RA
	if truncated {
		resp[2] |= 0x02
	}
	return resp
}

func startUDPServer(t *testing.T, port int, mutate func([]byte) []byte) *net.UDPConn {
	t.Helper()
	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port}
	conn, err := net.ListenUDP("udp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		buf := make([]byte, 4096)
		for {
			n, remote, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			resp := mutate(append([]byte(nil), buf[:n]...))
			_, _ = conn.WriteToUDP(resp, remote)
		}
	}()
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func startTCPServer(t *testing.T, port int, calls *atomic.Int32) (netip.AddrPort, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
				var length [2]byte
				if _, err := io.ReadFull(conn, length[:]); err != nil {
					return
				}
				query := make([]byte, int(binary.BigEndian.Uint16(length[:])))
				if _, err := io.ReadFull(conn, query); err != nil {
					return
				}
				if calls != nil {
					calls.Add(1)
				}
				resp := dnsResponse(query, false, false)
				binary.BigEndian.PutUint16(length[:], uint16(len(resp)))
				_, _ = conn.Write(append(length[:], resp...))
			}()
		}
	}()
	addr := ln.Addr().(*net.TCPAddr).AddrPort()
	return addr, func() { _ = ln.Close() }
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [6]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

func upstreamProvider(servers ...UpstreamConfig) func() []UpstreamConfig {
	return func() []UpstreamConfig { return servers }
}

func TestUpstreamDirectUDP(t *testing.T) {
	udp := startUDPServer(t, 0, func(q []byte) []byte { return dnsResponse(q, false, false) })
	addr := udp.LocalAddr().(*net.UDPAddr).AddrPort()
	client := NewUpstreamClient(upstreamProvider(UpstreamConfig{Addr: addr}), nil)
	resp, err := client.Exchange(context.Background(), testQuery(t, "example.com", 1, false))
	if err != nil {
		t.Fatal(err)
	}
	if len(resp) < 12 || resp[2]&0x80 == 0 {
		t.Fatalf("response = %x", resp)
	}
}

func TestUpstreamRetriesTCPOnTruncation(t *testing.T) {
	// Reserve a port with TCP, then bind UDP to the same port.
	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := tcpLn.Addr().(*net.TCPAddr).Port
	_ = tcpLn.Close()
	var tcpCalls atomic.Int32
	addr, closeTCP := startTCPServer(t, port, &tcpCalls)
	defer closeTCP()
	startUDPServer(t, port, func(q []byte) []byte { return dnsResponse(q, true, false) })
	client := NewUpstreamClient(upstreamProvider(UpstreamConfig{Addr: addr}), nil)
	resp, err := client.Exchange(context.Background(), testQuery(t, "example.com", 1, false))
	if err != nil {
		t.Fatal(err)
	}
	if resp[2]&0x02 != 0 {
		t.Fatal("expected untruncated TCP response")
	}
	if tcpCalls.Load() != 1 {
		t.Fatalf("tcp calls = %d", tcpCalls.Load())
	}
}

func TestUpstreamViaSOCKS(t *testing.T) {
	var tcpCalls atomic.Int32
	addr, closeTCP := startTCPServer(t, 0, &tcpCalls)
	defer closeTCP()
	var dialed atomic.Int32
	client := NewUpstreamClient(upstreamProvider(UpstreamConfig{Addr: addr, ViaSOCKS: true}),
		func(ctx context.Context, target netip.AddrPort) (net.Conn, error) {
			dialed.Add(1)
			return (&net.Dialer{}).DialContext(ctx, "tcp", target.String())
		})
	resp, err := client.Exchange(context.Background(), testQuery(t, "app.corp", 1, false))
	if err != nil {
		t.Fatal(err)
	}
	if len(resp) < 12 || dialed.Load() != 1 || tcpCalls.Load() != 1 {
		t.Fatalf("response=%d dialed=%d tcp=%d", len(resp), dialed.Load(), tcpCalls.Load())
	}
}

func TestUpstreamFallsBackOnBadResponse(t *testing.T) {
	bad := startUDPServer(t, 0, func(q []byte) []byte { return dnsResponse(q, false, true) })
	good := startUDPServer(t, 0, func(q []byte) []byte { return dnsResponse(q, false, false) })
	client := NewUpstreamClient(upstreamProvider(
		UpstreamConfig{Addr: bad.LocalAddr().(*net.UDPAddr).AddrPort()},
		UpstreamConfig{Addr: good.LocalAddr().(*net.UDPAddr).AddrPort()},
	), nil)
	if _, err := client.Exchange(context.Background(), testQuery(t, "example.com", 1, false)); err != nil {
		t.Fatal(err)
	}
}

func TestUpstreamRequiresServer(t *testing.T) {
	client := NewUpstreamClient(upstreamProvider(), nil)
	if _, err := client.Exchange(context.Background(), testQuery(t, "example.com", 1, false)); err == nil {
		t.Fatal("expected an error")
	}
}
