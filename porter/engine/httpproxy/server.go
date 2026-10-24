// Package httpproxy 在 loopback 上提供本地 HTTP 正向代理（普通 HTTP + CONNECT）。
// 数据面经 Dialer 转发到网关代理流，不经过控制通道，也不做 TLS 解密。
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
	"strconv"
	"strings"
	"sync"
	"time"

	protocol "github.com/lanmusec/teleporter/proto"
)

const (
	dialTimeout           = 15 * time.Second
	responseHeaderTimeout = 30 * time.Second
)

// Dialer 与 SOCKS5 共用 gateway/counting dialer 的最小数据面接口。
type Dialer interface {
	DialTCP(ctx context.Context, host string, port uint16) (io.ReadWriteCloser, error)
}

// Server 是本地 HTTP 代理。监听在 New 中建立，端口冲突会同步返回错误。
type Server struct {
	ln        net.Listener
	dialer    Dialer
	log       *slog.Logger
	http      *http.Server
	transport *http.Transport
	once      sync.Once
}

func New(dialer Dialer, listen string, log *slog.Logger) (*Server, error) {
	if dialer == nil || log == nil {
		return nil, errors.New("httpproxy: dialer and logger are required")
	}
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		return nil, fmt.Errorf("httpproxy: listen %s: %w", listen, err)
	}
	s := &Server{ln: ln, dialer: dialer, log: log}
	s.transport = &http.Transport{
		Proxy:                 nil,
		DialContext:           s.dialContext,
		ForceAttemptHTTP2:     false,
		DisableCompression:    true,
		MaxIdleConns:          64,
		MaxIdleConnsPerHost:   8,
		IdleConnTimeout:       90 * time.Second,
		ResponseHeaderTimeout: responseHeaderTimeout,
		ExpectContinueTimeout: time.Second,
	}
	s.http = &http.Server{
		Handler:           s,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       90 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
	return s, nil
}

func (s *Server) Addr() string { return s.ln.Addr().String() }

func (s *Server) Serve(ctx context.Context) error {
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = s.Close()
		case <-done:
		}
	}()
	err := s.http.Serve(s.ln)
	close(done)
	if errors.Is(err, http.ErrServerClosed) || errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}

func (s *Server) Close() error {
	var err error
	s.once.Do(func() {
		s.transport.CloseIdleConnections()
		err = s.http.Close()
		if e := s.ln.Close(); e != nil && !errors.Is(e, net.ErrClosed) && err == nil {
			err = e
		}
	})
	return err
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		s.handleConnect(w, r)
		return
	}
	s.handleHTTP(w, r)
}

func (s *Server) handleHTTP(w http.ResponseWriter, r *http.Request) {
	host, port, err := targetFromRequest(r)
	if err != nil {
		s.writeHTTPError(w, r, err)
		return
	}
	if hasUpgrade(r.Header) {
		// 明文 Upgrade（例如 ws://）不在 v1 范围；wss:// 走 CONNECT。
		s.writeHTTPError(w, r, &requestError{code: http.StatusNotImplemented, err: errors.New("upgrade is not supported")})
		return
	}

	out := r.Clone(r.Context())
	out.RequestURI = ""
	out.URL.Scheme = "http"
	out.URL.Host = net.JoinHostPort(host, strconv.Itoa(int(port)))
	removeHopByHop(out.Header)
	out.Header.Del("Proxy-Authorization")
	out.Header.Del("Proxy-Connection")

	resp, err := s.transport.RoundTrip(out)
	if err != nil {
		s.log.Warn("http proxy request failed", "target", out.URL.Host, "err", err)
		s.writeHTTPError(w, r, err)
		return
	}
	defer resp.Body.Close()

	removeHopByHop(resp.Header)
	removeHopByHop(resp.Trailer)
	copyHeader(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	if _, err := io.Copy(w, resp.Body); err != nil {
		s.log.Debug("http proxy response copy failed", "target", out.URL.Host, "err", err)
	}
}

func (s *Server) handleConnect(w http.ResponseWriter, r *http.Request) {
	host, port, err := targetFromRequest(r)
	if err != nil {
		s.writeConnectError(w, err)
		return
	}
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		s.writeConnectError(w, &requestError{code: http.StatusInternalServerError, err: errors.New("hijacking is not supported")})
		return
	}
	conn, brw, err := hijacker.Hijack()
	if err != nil {
		s.log.Warn("http proxy hijack failed", "err", err)
		return
	}
	defer conn.Close()

	ctx, cancel := context.WithTimeout(r.Context(), dialTimeout)
	stream, err := s.dialer.DialTCP(ctx, host, port)
	cancel()
	if err != nil {
		s.log.Warn("http proxy connect failed", "target", net.JoinHostPort(host, strconv.Itoa(int(port))), "err", err)
		s.writeConnectStatus(brw, err)
		return
	}
	defer stream.Close()

	if _, err := brw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	if err := brw.Flush(); err != nil {
		return
	}
	s.log.Info("http proxy connect", "target", net.JoinHostPort(host, strconv.Itoa(int(port))))

	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(stream, brw)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(conn, stream)
		done <- struct{}{}
	}()
	<-done
	_ = conn.Close()
	_ = stream.Close()
	<-done
}

func (s *Server) dialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if network != "tcp" && network != "tcp4" && network != "tcp6" {
		return nil, fmt.Errorf("httpproxy: unsupported network %q", network)
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("httpproxy: invalid target %q: %w", addr, err)
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || port == 0 {
		return nil, fmt.Errorf("httpproxy: invalid target port %q", portStr)
	}
	ctx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	stream, err := s.dialer.DialTCP(ctx, host, uint16(port))
	if err != nil {
		return nil, err
	}
	return &streamConn{ReadWriteCloser: stream}, nil
}

func (s *Server) writeHTTPError(w http.ResponseWriter, r *http.Request, err error) {
	code := statusFor(err)
	if r.Context().Err() != nil {
		return
	}
	http.Error(w, http.StatusText(code), code)
}

func (s *Server) writeConnectError(w http.ResponseWriter, err error) {
	code := statusFor(err)
	if hijacker, ok := w.(http.Hijacker); ok {
		conn, brw, herr := hijacker.Hijack()
		if herr == nil {
			defer conn.Close()
			s.writeConnectStatus(brw, err)
			return
		}
	}
	w.WriteHeader(code)
}

func (s *Server) writeConnectStatus(brw *bufio.ReadWriter, err error) {
	code := statusFor(err)
	_, _ = fmt.Fprintf(brw, "HTTP/1.1 %d %s\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
		code, http.StatusText(code))
	_ = brw.Flush()
}

func targetFromRequest(r *http.Request) (string, uint16, error) {
	hostport := r.URL.Host
	if hostport == "" {
		hostport = r.Host
	}
	if hostport == "" {
		return "", 0, &requestError{code: http.StatusBadRequest, err: errors.New("missing target host")}
	}
	if r.URL.Scheme != "" && !strings.EqualFold(r.URL.Scheme, "http") && r.Method != http.MethodConnect {
		return "", 0, &requestError{code: http.StatusBadRequest, err: fmt.Errorf("unsupported scheme %q", r.URL.Scheme)}
	}
	host, portStr, err := net.SplitHostPort(hostport)
	if err != nil {
		if r.Method == http.MethodConnect {
			return "", 0, &requestError{code: http.StatusBadRequest, err: fmt.Errorf("CONNECT target %q must include a port", hostport)}
		}
		host = hostport
		portStr = "80"
	}
	if host == "" {
		return "", 0, &requestError{code: http.StatusBadRequest, err: errors.New("empty target host")}
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || port == 0 {
		return "", 0, &requestError{code: http.StatusBadRequest, err: fmt.Errorf("invalid target port %q", portStr)}
	}
	return strings.Trim(host, "[]"), uint16(port), nil
}

func hasUpgrade(h http.Header) bool {
	if h.Get("Upgrade") != "" {
		return true
	}
	for _, token := range connectionTokens(h) {
		if strings.EqualFold(token, "upgrade") {
			return true
		}
	}
	return false
}

func removeHopByHop(h http.Header) {
	for _, token := range connectionTokens(h) {
		h.Del(token)
	}
	for _, name := range []string{
		"Connection", "Proxy-Connection", "Proxy-Authenticate", "Proxy-Authorization",
		"Keep-Alive", "Te", "Trailer", "Transfer-Encoding", "Upgrade",
	} {
		h.Del(name)
	}
}

func connectionTokens(h http.Header) []string {
	var tokens []string
	for _, value := range h.Values("Connection") {
		for _, token := range strings.Split(value, ",") {
			if token = strings.TrimSpace(token); token != "" {
				tokens = append(tokens, token)
			}
		}
	}
	return tokens
}

func copyHeader(dst, src http.Header) {
	for key, values := range src {
		for _, value := range values {
			dst.Add(key, value)
		}
	}
}

func statusFor(err error) int {
	var reqErr *requestError
	if errors.As(err, &reqErr) {
		return reqErr.code
	}
	var coded interface {
		ProxyCode() protocol.ProxyError_Code
	}
	if !errors.As(err, &coded) {
		return http.StatusBadGateway
	}
	switch coded.ProxyCode() {
	case protocol.ProxyError_CODE_ACL_DENIED,
		protocol.ProxyError_CODE_EGRESS_DENIED,
		protocol.ProxyError_CODE_UNAUTHENTICATED,
		protocol.ProxyError_CODE_CREDENTIAL_EXPIRED,
		protocol.ProxyError_CODE_DEVICE_REVOKED,
		protocol.ProxyError_CODE_NETWORK_FORBIDDEN:
		return http.StatusForbidden
	case protocol.ProxyError_CODE_INVALID_REQUEST:
		return http.StatusBadRequest
	case protocol.ProxyError_CODE_LIMIT_EXCEEDED:
		return http.StatusTooManyRequests
	default:
		return http.StatusBadGateway
	}
}

type requestError struct {
	code int
	err  error
}

func (e *requestError) Error() string { return e.err.Error() }
func (e *requestError) Unwrap() error { return e.err }

// streamConn 把 gateway 流适配成 http.Transport 需要的 net.Conn。
type streamConn struct {
	io.ReadWriteCloser
}

func (c *streamConn) LocalAddr() net.Addr  { return streamAddr("local") }
func (c *streamConn) RemoteAddr() net.Addr { return streamAddr("remote") }

func (c *streamConn) SetDeadline(t time.Time) error {
	if conn, ok := c.ReadWriteCloser.(interface{ SetDeadline(time.Time) error }); ok {
		return conn.SetDeadline(t)
	}
	return nil
}

func (c *streamConn) SetReadDeadline(t time.Time) error {
	if conn, ok := c.ReadWriteCloser.(interface{ SetReadDeadline(time.Time) error }); ok {
		return conn.SetReadDeadline(t)
	}
	return nil
}

func (c *streamConn) SetWriteDeadline(t time.Time) error {
	if conn, ok := c.ReadWriteCloser.(interface{ SetWriteDeadline(time.Time) error }); ok {
		return conn.SetWriteDeadline(t)
	}
	return nil
}

type streamAddr string

func (a streamAddr) Network() string { return "tcp" }
func (a streamAddr) String() string  { return string(a) }
