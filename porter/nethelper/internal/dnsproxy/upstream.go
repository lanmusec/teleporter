package dnsproxy

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"time"
)

const (
	attemptTimeout = 2500 * time.Millisecond
	maxDNSMessage  = 65535
)

// UpstreamConfig is one system DNS server. ViaSOCKS is set when the address is
// inside the current gateway egress, so the query must be sent over the local
// SOCKS TCP path to avoid a TUN routing loop.
type UpstreamConfig struct {
	Addr     netip.AddrPort
	ViaSOCKS bool
}

type TCPDialFunc func(ctx context.Context, addr netip.AddrPort) (net.Conn, error)

// UpstreamClient resolves through the host's pre-capture DNS servers. Direct
// servers use UDP with TCP retry on truncation; in-egress servers use SOCKS TCP.
type UpstreamClient struct {
	provider  func() []UpstreamConfig
	dialSOCKS TCPDialFunc
	dialer    net.Dialer
}

func NewUpstreamClient(provider func() []UpstreamConfig, dialSOCKS TCPDialFunc) *UpstreamClient {
	return &UpstreamClient{provider: provider, dialSOCKS: dialSOCKS}
}

func (c *UpstreamClient) Exchange(ctx context.Context, query []byte) ([]byte, error) {
	if len(query) < 12 || len(query) > maxDNSMessage {
		return nil, errors.New("DNS 查询长度无效")
	}
	servers := c.provider()
	if len(servers) == 0 {
		return nil, errors.New("没有可用的系统 DNS 服务器")
	}
	var lastErr error
	for _, server := range servers {
		if !server.Addr.IsValid() || server.Addr.Port() == 0 {
			continue
		}
		resp, err := c.exchange(ctx, server, query)
		if err == nil {
			return resp, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("没有可用的系统 DNS 服务器")
	}
	return nil, lastErr
}

func (c *UpstreamClient) exchange(ctx context.Context, server UpstreamConfig, query []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, attemptTimeout)
	defer cancel()
	if server.ViaSOCKS {
		resp, err := c.exchangeTCP(ctx, server.Addr, query, true)
		if err != nil {
			return nil, fmt.Errorf("DNS %s（经 SOCKS）: %w", server.Addr, err)
		}
		return resp, nil
	}
	resp, err := c.exchangeUDP(ctx, server.Addr, query)
	if errors.Is(err, errTruncated) {
		resp, err = c.exchangeTCP(ctx, server.Addr, query, false)
	}
	if err != nil {
		return nil, fmt.Errorf("DNS %s: %w", server.Addr, err)
	}
	return resp, nil
}

var errTruncated = errors.New("DNS response truncated")

func (c *UpstreamClient) exchangeUDP(ctx context.Context, addr netip.AddrPort, query []byte) ([]byte, error) {
	network := "udp4"
	if !addr.Addr().Is4() {
		network = "udp6"
	}
	conn, err := c.dialer.DialContext(ctx, network, addr.String())
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	applyDeadline(ctx, conn)
	if _, err := conn.Write(query); err != nil {
		return nil, err
	}
	buf := make([]byte, maxDNSMessage)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	resp := buf[:n]
	if err := validateResponse(query, resp); err != nil {
		return nil, err
	}
	if resp[2]&0x02 != 0 {
		return nil, errTruncated
	}
	return resp, nil
}

func (c *UpstreamClient) exchangeTCP(ctx context.Context, addr netip.AddrPort, query []byte, viaSOCKS bool) ([]byte, error) {
	var conn net.Conn
	var err error
	if viaSOCKS {
		if c.dialSOCKS == nil {
			return nil, errors.New("SOCKS 通道未配置")
		}
		conn, err = c.dialSOCKS(ctx, addr)
	} else {
		network := "tcp4"
		if !addr.Addr().Is4() {
			network = "tcp6"
		}
		conn, err = c.dialer.DialContext(ctx, network, addr.String())
	}
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	applyDeadline(ctx, conn)
	var length [2]byte
	if len(query) > maxDNSMessage {
		return nil, errors.New("DNS 查询过长")
	}
	binary.BigEndian.PutUint16(length[:], uint16(len(query)))
	if _, err := conn.Write(append(length[:], query...)); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(conn, length[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(length[:]))
	if n < 12 {
		return nil, errors.New("DNS TCP 响应长度无效")
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(conn, buf); err != nil {
		return nil, err
	}
	if err := validateResponse(query, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func applyDeadline(ctx context.Context, conn net.Conn) {
	if d, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(d)
		return
	}
	_ = conn.SetDeadline(time.Now().Add(attemptTimeout))
}

func validateResponse(query, resp []byte) error {
	if len(resp) < 12 {
		return errors.New("DNS 响应过短")
	}
	if query[0] != resp[0] || query[1] != resp[1] {
		return errors.New("DNS 响应 ID 不匹配")
	}
	if resp[2]&0x80 == 0 {
		return errors.New("DNS 响应标志无效")
	}
	return nil
}
