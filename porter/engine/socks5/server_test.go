package socks5

import (
	"context"
	"encoding/binary"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	protocol "github.com/lanmusec/teleporter/proto"
	"github.com/lanmusec/teleporter/shared/proxyproto"
)

type fakeDialer struct {
	tcpErr error
	udpErr error
}

func (f *fakeDialer) DialTCP(_ context.Context, host string, port uint16) (io.ReadWriteCloser, error) {
	if f.tcpErr != nil {
		return nil, f.tcpErr
	}
	a, b := net.Pipe()
	go func() {
		defer b.Close()
		_, _ = io.Copy(b, b)
	}()
	return a, nil
}

func (f *fakeDialer) OpenUDP(_ context.Context) (UDPAssociation, error) {
	if f.udpErr != nil {
		return nil, f.udpErr
	}
	return &fakeUDP{recv: make(chan udpPacket, 8), closed: make(chan struct{})}, nil
}

type udpPacket struct {
	host string
	port uint16
	data []byte
}

type fakeUDP struct {
	recv   chan udpPacket
	closed chan struct{}
}

func (u *fakeUDP) Send(host string, port uint16, data []byte) error {
	u.recv <- udpPacket{host: host, port: port, data: append([]byte(nil), data...)}
	return nil
}

func (u *fakeUDP) Receive() (string, uint16, []byte, error) {
	select {
	case p := <-u.recv:
		return p.host, p.port, p.data, nil
	case <-u.closed:
		return "", 0, nil, io.EOF
	}
}

func (u *fakeUDP) Close() error {
	select {
	case <-u.closed:
	default:
		close(u.closed)
	}
	return nil
}

type codedError struct{ code protocol.ProxyError_Code }

func (e *codedError) Error() string                       { return e.code.String() }
func (e *codedError) ProxyCode() protocol.ProxyError_Code { return e.code }

func startServer(t *testing.T, d Dialer) *Server {
	t.Helper()
	return startServerWithLogger(t, d, slog.New(slog.NewTextHandler(io.Discard, nil)))
}

func startServerWithLogger(t *testing.T, d Dialer, logger *slog.Logger) *Server {
	t.Helper()
	srv, err := New(d, "127.0.0.1:0", logger)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); _ = srv.Close() })
	go func() { _ = srv.Serve(ctx) }()
	return srv
}

func greeting(t *testing.T, conn net.Conn) {
	t.Helper()
	if _, err := conn.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	var b [2]byte
	if _, err := io.ReadFull(conn, b[:]); err != nil {
		t.Fatal(err)
	}
	if b[0] != 5 || b[1] != 0 {
		t.Fatalf("greeting reply = %v", b)
	}
}

func readReply(t *testing.T, conn net.Conn) byte {
	t.Helper()
	var b [10]byte
	if _, err := io.ReadFull(conn, b[:]); err != nil {
		t.Fatal(err)
	}
	if b[0] != 5 {
		t.Fatalf("reply version = %d", b[0])
	}
	return b[1]
}

func connectRequest(t *testing.T, conn net.Conn, host string, port uint16) byte {
	t.Helper()
	req := []byte{5, 1, 0, 3, byte(len(host))}
	req = append(req, host...)
	req = binary.BigEndian.AppendUint16(req, port)
	if _, err := conn.Write(req); err != nil {
		t.Fatal(err)
	}
	return readReply(t, conn)
}

func TestSOCKS5ConnectEcho(t *testing.T) {
	srv := startServer(t, &fakeDialer{})
	conn, err := net.Dial("tcp", srv.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	greeting(t, conn)
	if rep := connectRequest(t, conn, "example.com", 443); rep != proxyproto.SOCKS5RepSuccess {
		t.Fatalf("reply = %#x", rep)
	}
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "ping" {
		t.Fatalf("echo = %q", buf)
	}
}

type syncBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

func TestSOCKS5ConnectLogsAccess(t *testing.T) {
	out := &syncBuffer{}
	srv := startServerWithLogger(t, &fakeDialer{}, slog.New(slog.NewTextHandler(out, nil)))
	conn, err := net.Dial("tcp", srv.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	greeting(t, conn)
	if rep := connectRequest(t, conn, "example.com", 443); rep != proxyproto.SOCKS5RepSuccess {
		t.Fatalf("reply = %#x", rep)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		line := out.String()
		if strings.Contains(line, "level=INFO") && strings.Contains(line, `msg="socks5 connect"`) &&
			strings.Contains(line, "target=example.com:443") {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("connect log missing: %q", line)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestSOCKS5ProxyErrorMapping(t *testing.T) {
	srv := startServer(t, &fakeDialer{tcpErr: &codedError{code: protocol.ProxyError_CODE_ACL_DENIED}})
	conn, err := net.Dial("tcp", srv.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	greeting(t, conn)
	if rep := connectRequest(t, conn, "example.com", 80); rep != proxyproto.SOCKS5RepNotAllowed {
		t.Fatalf("reply = %#x, want not allowed", rep)
	}
}

func TestSOCKS5CommandNotSupported(t *testing.T) {
	srv := startServer(t, &fakeDialer{})
	conn, err := net.Dial("tcp", srv.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	greeting(t, conn)
	// BIND 不支持。
	req := []byte{5, proxyproto.SOCKS5CmdBind, 0, 1, 127, 0, 0, 1, 0, 80}
	if _, err := conn.Write(req); err != nil {
		t.Fatal(err)
	}
	if rep := readReply(t, conn); rep != proxyproto.SOCKS5RepCommandNotSupported {
		t.Fatalf("reply = %#x", rep)
	}
}

func TestSOCKS5UDPAssociate(t *testing.T) {
	srv := startServer(t, &fakeDialer{})
	ctrl, err := net.Dial("tcp", srv.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer ctrl.Close()
	greeting(t, ctrl)
	// UDP ASSOCIATE，客户端地址占位 0.0.0.0:0。
	req := []byte{5, proxyproto.SOCKS5CmdUDPAssociate, 0, 1, 0, 0, 0, 0, 0, 0}
	if _, err := ctrl.Write(req); err != nil {
		t.Fatal(err)
	}
	var reply [10]byte
	if _, err := io.ReadFull(ctrl, reply[:]); err != nil {
		t.Fatal(err)
	}
	if reply[1] != proxyproto.SOCKS5RepSuccess {
		t.Fatalf("udp reply = %v", reply)
	}
	bind := &net.UDPAddr{
		IP:   net.IPv4(reply[4], reply[5], reply[6], reply[7]),
		Port: int(binary.BigEndian.Uint16(reply[8:10])),
	}
	udp, err := net.DialUDP("udp", nil, bind)
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()

	payload := []byte{0, 0, 0, 3, 11}
	payload = append(payload, []byte("dns.example")...)
	payload = binary.BigEndian.AppendUint16(payload, 53)
	payload = append(payload, []byte("dns")...)
	if _, err := udp.Write(payload); err != nil {
		t.Fatal(err)
	}
	_ = udp.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 2048)
	n, err := udp.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	host, port, data, err := parseUDPDatagram(buf[:n])
	if err != nil {
		t.Fatalf("parse reply: %v", err)
	}
	if host != "dns.example" || port != 53 || string(data) != "dns" {
		t.Fatalf("udp reply = %s:%d %q", host, port, data)
	}
}
