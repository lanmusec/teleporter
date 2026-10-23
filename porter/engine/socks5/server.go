// Package socks5 在 127.0.0.1 提供本地 SOCKS5 TCP CONNECT 与 UDP ASSOCIATE；
// 数据面经 Dialer 转发到网关代理流，不经过控制通道。
package socks5

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strconv"
	"sync"
	"time"

	protocol "github.com/lanmusec/teleporter/proto"
	"github.com/lanmusec/teleporter/shared/proxyproto"
)

type Dialer interface {
	DialTCP(ctx context.Context, host string, port uint16) (io.ReadWriteCloser, error)
	OpenUDP(ctx context.Context) (UDPAssociation, error)
}

type UDPAssociation interface {
	Send(host string, port uint16, data []byte) error
	Receive() (host string, port uint16, data []byte, err error)
	Close() error
}

type Server struct {
	ln     net.Listener
	dialer Dialer
	log    *slog.Logger
	once   sync.Once
}

func New(dialer Dialer, listen string, log *slog.Logger) (*Server, error) {
	if dialer == nil || log == nil {
		return nil, errors.New("socks5: dialer and logger are required")
	}
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		return nil, fmt.Errorf("socks5: listen %s: %w", listen, err)
	}
	return &Server{ln: ln, dialer: dialer, log: log}, nil
}

func (s *Server) Addr() string { return s.ln.Addr().String() }

func (s *Server) Serve(ctx context.Context) error {
	go func() {
		<-ctx.Done()
		_ = s.Close()
	}()
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			select {
			case <-ctx.Done():
				return nil
			default:
			}
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		go s.handle(conn)
	}
}

func (s *Server) Close() error {
	var err error
	s.once.Do(func() { err = s.ln.Close() })
	return err
}

func (s *Server) handle(conn net.Conn) {
	defer conn.Close()
	br := bufio.NewReader(conn)
	if err := handshake(br, conn); err != nil {
		s.log.Debug("socks5 handshake failed", "remote", conn.RemoteAddr().String(), "err", err)
		return
	}
	cmd, host, port, err := readRequest(br)
	if err != nil {
		s.log.Debug("socks5 request failed", "err", err)
		_ = writeReply(conn, proxyproto.SOCKS5RepGeneralFailure)
		return
	}
	switch cmd {
	case proxyproto.SOCKS5CmdConnect:
		s.handleConnect(conn, br, host, port)
	case proxyproto.SOCKS5CmdUDPAssociate:
		s.handleUDP(conn, br)
	default:
		_ = writeReply(conn, proxyproto.SOCKS5RepCommandNotSupported)
	}
}

func handshake(br *bufio.Reader, w io.Writer) error {
	var head [2]byte
	if _, err := io.ReadFull(br, head[:]); err != nil {
		return err
	}
	if head[0] != proxyproto.SOCKS5Version {
		return fmt.Errorf("unsupported socks version %d", head[0])
	}
	methods := make([]byte, head[1])
	if _, err := io.ReadFull(br, methods); err != nil {
		return err
	}
	ok := false
	for _, m := range methods {
		if m == proxyproto.SOCKS5MethodNoAuth {
			ok = true
			break
		}
	}
	if !ok {
		_, _ = w.Write([]byte{proxyproto.SOCKS5Version, proxyproto.SOCKS5MethodNoAcceptable})
		return errors.New("no acceptable auth method")
	}
	_, err := w.Write([]byte{proxyproto.SOCKS5Version, proxyproto.SOCKS5MethodNoAuth})
	return err
}

func readRequest(br *bufio.Reader) (cmd byte, host string, port uint16, err error) {
	var head [4]byte
	if _, err = io.ReadFull(br, head[:]); err != nil {
		return 0, "", 0, err
	}
	if head[0] != proxyproto.SOCKS5Version || head[2] != 0 {
		return 0, "", 0, errors.New("invalid request header")
	}
	host, err = readAddr(br, head[3])
	if err != nil {
		return 0, "", 0, err
	}
	var p [2]byte
	if _, err = io.ReadFull(br, p[:]); err != nil {
		return 0, "", 0, err
	}
	return head[1], host, binary.BigEndian.Uint16(p[:]), nil
}

func readAddr(r io.Reader, atyp byte) (string, error) {
	switch atyp {
	case proxyproto.SOCKS5AtypIPv4:
		b := make([]byte, 4)
		if _, err := io.ReadFull(r, b); err != nil {
			return "", err
		}
		return net.IP(b).String(), nil
	case proxyproto.SOCKS5AtypIPv6:
		b := make([]byte, 16)
		if _, err := io.ReadFull(r, b); err != nil {
			return "", err
		}
		return net.IP(b).String(), nil
	case proxyproto.SOCKS5AtypDomain:
		var l [1]byte
		if _, err := io.ReadFull(r, l[:]); err != nil {
			return "", err
		}
		if l[0] == 0 {
			return "", errors.New("empty domain")
		}
		b := make([]byte, l[0])
		if _, err := io.ReadFull(r, b); err != nil {
			return "", err
		}
		return string(b), nil
	default:
		return "", fmt.Errorf("unsupported address type %d", atyp)
	}
}

func (s *Server) handleConnect(conn net.Conn, br *bufio.Reader, host string, port uint16) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	target := net.JoinHostPort(host, strconv.Itoa(int(port)))
	stream, err := s.dialer.DialTCP(ctx, host, port)
	if err != nil {
		s.log.Warn("socks5 connect failed", "target", target, "err", err)
		_ = writeReply(conn, replyFor(err))
		return
	}
	defer stream.Close()
	if err := writeReply(conn, proxyproto.SOCKS5RepSuccess); err != nil {
		return
	}
	s.log.Info("socks5 connect", "target", target)
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(stream, br); done <- struct{}{} }()
	go func() { _, _ = io.Copy(conn, stream); done <- struct{}{} }()
	<-done
	_ = conn.Close()
	_ = stream.Close()
	<-done
}

func (s *Server) handleUDP(conn net.Conn, br *bufio.Reader) {
	udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		_ = writeReply(conn, proxyproto.SOCKS5RepGeneralFailure)
		return
	}
	defer udpConn.Close()
	assoc, err := s.dialer.OpenUDP(context.Background())
	if err != nil {
		s.log.Warn("socks5 udp associate failed", "err", err)
		_ = writeReply(conn, replyFor(err))
		return
	}
	if err := writeUDPReply(conn, udpConn.LocalAddr().(*net.UDPAddr)); err != nil {
		assoc.Close()
		return
	}
	s.log.Info("socks5 udp associate")

	var (
		mu         sync.Mutex
		clientAddr *net.UDPAddr
		closeOnce  sync.Once
	)
	cleanup := func() {
		closeOnce.Do(func() {
			_ = assoc.Close()
			_ = udpConn.Close()
		})
	}
	defer cleanup()

	// 控制连接 EOF 即结束关联。
	go func() {
		_, _ = io.Copy(io.Discard, br)
		cleanup()
	}()
	// 网关 -> 本地客户端。
	go func() {
		defer cleanup()
		for {
			host, port, data, err := assoc.Receive()
			if err != nil {
				return
			}
			mu.Lock()
			addr := clientAddr
			mu.Unlock()
			if addr == nil {
				continue
			}
			pkt, err := encodeUDPDatagram(host, port, data)
			if err != nil {
				continue
			}
			_, _ = udpConn.WriteToUDP(pkt, addr)
		}
	}()

	buf := make([]byte, 65535)
	for {
		_ = udpConn.SetReadDeadline(time.Now().Add(time.Second))
		n, addr, err := udpConn.ReadFromUDP(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			return
		}
		host, port, data, err := parseUDPDatagram(buf[:n])
		if err != nil {
			continue
		}
		mu.Lock()
		clientAddr = addr
		mu.Unlock()
		if err := assoc.Send(host, port, data); err != nil {
			s.log.Debug("socks5 udp send failed", "err", err)
			return
		}
	}
}

func replyFor(err error) byte {
	var coded interface {
		ProxyCode() protocol.ProxyError_Code
	}
	if errors.As(err, &coded) {
		return proxyproto.SOCKS5Reply(coded.ProxyCode())
	}
	return proxyproto.SOCKS5RepGeneralFailure
}

func writeReply(w io.Writer, rep byte) error {
	_, err := w.Write([]byte{proxyproto.SOCKS5Version, rep, 0, proxyproto.SOCKS5AtypIPv4, 0, 0, 0, 0, 0, 0})
	return err
}

func writeUDPReply(w io.Writer, addr *net.UDPAddr) error {
	ip := addr.IP.To4()
	if ip == nil {
		return errors.New("socks5: udp bind address is not IPv4")
	}
	buf := []byte{proxyproto.SOCKS5Version, proxyproto.SOCKS5RepSuccess, 0, proxyproto.SOCKS5AtypIPv4}
	buf = append(buf, ip...)
	buf = binary.BigEndian.AppendUint16(buf, uint16(addr.Port))
	_, err := w.Write(buf)
	return err
}

func parseUDPDatagram(b []byte) (host string, port uint16, data []byte, err error) {
	if len(b) < 4 {
		return "", 0, nil, errors.New("short udp datagram")
	}
	if b[0] != 0 || b[1] != 0 {
		return "", 0, nil, errors.New("invalid udp reserved bytes")
	}
	if b[2] != 0 {
		return "", 0, nil, errors.New("fragmented udp is not supported")
	}
	atyp := b[3]
	r := bytes.NewReader(b[4:])
	host, err = readAddr(r, atyp)
	if err != nil {
		return "", 0, nil, err
	}
	var p [2]byte
	if _, err := io.ReadFull(r, p[:]); err != nil {
		return "", 0, nil, err
	}
	port = binary.BigEndian.Uint16(p[:])
	rest, err := io.ReadAll(r)
	if err != nil {
		return "", 0, nil, err
	}
	return host, port, rest, nil
}

func encodeUDPDatagram(host string, port uint16, data []byte) ([]byte, error) {
	ip := net.ParseIP(host)
	buf := []byte{0, 0, 0}
	switch {
	case ip != nil && ip.To4() != nil:
		buf = append(buf, proxyproto.SOCKS5AtypIPv4)
		buf = append(buf, ip.To4()...)
	case ip != nil:
		buf = append(buf, proxyproto.SOCKS5AtypIPv6)
		buf = append(buf, ip.To16()...)
	default:
		if len(host) == 0 || len(host) > proxyproto.MaxDomainLength {
			return nil, errors.New("invalid udp source address")
		}
		buf = append(buf, proxyproto.SOCKS5AtypDomain, byte(len(host)))
		buf = append(buf, host...)
	}
	buf = binary.BigEndian.AppendUint16(buf, port)
	buf = append(buf, data...)
	return buf, nil
}
