package httpproxy

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"
	"time"

	protocol "github.com/lanmusec/teleporter/proto"
)

type directDialer struct {
	tcpErr error
}

func (d *directDialer) DialTCP(ctx context.Context, host string, port uint16) (io.ReadWriteCloser, error) {
	if d.tcpErr != nil {
		return nil, d.tcpErr
	}
	var nd net.Dialer
	return nd.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(int(port))))
}

type codedError struct{ code protocol.ProxyError_Code }

func (e *codedError) Error() string                       { return e.code.String() }
func (e *codedError) ProxyCode() protocol.ProxyError_Code { return e.code }

func startProxy(t *testing.T, dialer Dialer) *Server {
	t.Helper()
	srv, err := New(dialer, "127.0.0.1:0", slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		cancel()
		_ = srv.Close()
	})
	go func() { _ = srv.Serve(ctx) }()
	return srv
}

func proxyHTTPClient(t *testing.T, srv *Server) *http.Client {
	t.Helper()
	proxyURL, err := url.Parse("http://" + srv.Addr())
	if err != nil {
		t.Fatal(err)
	}
	return &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		Timeout:   5 * time.Second,
	}
}

func TestHTTPProxyForwardsRequestAndStripsHopByHop(t *testing.T) {
	var gotXRemove, gotProxyAuthorization, gotProxyConnection string
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotXRemove = r.Header.Get("X-Remove")
		gotProxyAuthorization = r.Header.Get("Proxy-Authorization")
		gotProxyConnection = r.Header.Get("Proxy-Connection")
		w.Header().Set("Connection", "X-Target-Hop")
		w.Header().Set("X-Target-Hop", "should-strip")
		w.Header().Set("Keep-Alive", "timeout=5")
		w.Header().Set("X-Normal", "kept")
		fmt.Fprint(w, "proxy-ok")
	}))
	defer target.Close()

	srv := startProxy(t, &directDialer{})
	req, err := http.NewRequest(http.MethodGet, target.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Connection", "X-Remove")
	req.Header.Set("X-Remove", "should-strip")
	req.Header.Set("Proxy-Authorization", "Basic c2VjcmV0")
	req.Header.Set("Proxy-Connection", "keep-alive")
	resp, err := proxyHTTPClient(t, srv).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK || string(body) != "proxy-ok" {
		t.Fatalf("response = %d %q", resp.StatusCode, body)
	}
	if gotXRemove != "" || gotProxyAuthorization != "" || gotProxyConnection != "" {
		t.Fatalf("hop-by-hop headers reached target: X-Remove=%q Proxy-Authorization=%q Proxy-Connection=%q",
			gotXRemove, gotProxyAuthorization, gotProxyConnection)
	}
	if resp.Header.Get("X-Normal") != "kept" {
		t.Fatalf("normal header missing: %v", resp.Header)
	}
	if resp.Header.Get("X-Target-Hop") != "" || resp.Header.Get("Keep-Alive") != "" {
		t.Fatalf("response hop-by-hop headers were not stripped: %v", resp.Header)
	}
}

func TestHTTPProxyConnectTunnel(t *testing.T) {
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		conn, err := echo.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = io.Copy(conn, conn)
	}()

	srv := startProxy(t, &directDialer{})
	conn, err := net.Dial("tcp", srv.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	target := echo.Addr().String()
	if _, err := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT status = %d", resp.StatusCode)
	}
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(br, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "ping" {
		t.Fatalf("echo = %q", buf)
	}
}

func TestHTTPProxyErrorMapping(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want int
	}{
		{"acl", &codedError{code: protocol.ProxyError_CODE_ACL_DENIED}, http.StatusForbidden},
		{"egress", &codedError{code: protocol.ProxyError_CODE_EGRESS_DENIED}, http.StatusForbidden},
		{"revoked", &codedError{code: protocol.ProxyError_CODE_DEVICE_REVOKED}, http.StatusForbidden},
		{"limit", &codedError{code: protocol.ProxyError_CODE_LIMIT_EXCEEDED}, http.StatusTooManyRequests},
		{"unreachable", &codedError{code: protocol.ProxyError_CODE_TARGET_UNREACHABLE}, http.StatusBadGateway},
		{"generic", errors.New("boom"), http.StatusBadGateway},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := startProxy(t, &directDialer{tcpErr: tt.err})
			req, err := http.NewRequest(http.MethodGet, "http://example.test/", nil)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := proxyHTTPClient(t, srv).Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != tt.want {
				t.Fatalf("status = %d, want %d", resp.StatusCode, tt.want)
			}
		})
	}
}

func TestHTTPProxyConnectErrorStatus(t *testing.T) {
	srv := startProxy(t, &directDialer{tcpErr: &codedError{code: protocol.ProxyError_CODE_ACL_DENIED}})
	conn, err := net.Dial("tcp", srv.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := fmt.Fprint(conn, "CONNECT example.test:443 HTTP/1.1\r\nHost: example.test:443\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("CONNECT status = %d, want 403", resp.StatusCode)
	}
}

func TestHTTPProxyRejectsPlaintextUpgrade(t *testing.T) {
	srv := startProxy(t, &directDialer{})
	conn, err := net.Dial("tcp", srv.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	req := "GET http://example.test/ HTTP/1.1\r\nHost: example.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"
	if _, err := io.WriteString(conn, req); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusNotImplemented {
		t.Fatalf("status = %d, want 501", resp.StatusCode)
	}
}

func TestTargetFromRequest(t *testing.T) {
	tests := []struct {
		name     string
		method   string
		urlHost  string
		host     string
		wantHost string
		wantPort uint16
		wantErr  bool
	}{
		{"absolute", http.MethodGet, "example.com:8080", "", "example.com", 8080, false},
		{"default port", http.MethodGet, "example.com", "", "example.com", 80, false},
		{"origin form", http.MethodGet, "", "example.com:8081", "example.com", 8081, false},
		{"ipv6", http.MethodGet, "[::1]:8080", "", "::1", 8080, false},
		{"bad port", http.MethodGet, "example.com:99999", "", "", 0, true},
		{"missing", http.MethodGet, "", "", "", 0, true},
		{"connect needs port", http.MethodConnect, "example.com", "", "", 0, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := &http.Request{
				Method: tt.method,
				URL:    &url.URL{Scheme: "http", Host: tt.urlHost},
				Host:   tt.host,
			}
			host, port, err := targetFromRequest(req)
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if host != tt.wantHost || port != tt.wantPort {
				t.Fatalf("target = %s:%d, want %s:%d", host, port, tt.wantHost, tt.wantPort)
			}
		})
	}
}

func TestProxyClose(t *testing.T) {
	srv := startProxy(t, &directDialer{})
	if err := srv.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := net.DialTimeout("tcp", srv.Addr(), 200*time.Millisecond); err == nil {
		t.Fatal("listener still accepting after Close")
	}
	if err := srv.Close(); err != nil {
		t.Fatal(err)
	}
}
