// Package socks is the net-helper's SOCKS5 client. It only dials the local
// tporter engine and is deliberately limited to unauthenticated CONNECT and
// UDP ASSOCIATE.
package socks

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/lanmusec/teleporter/shared/proxyproto"
)

const handshakeTimeout = 10 * time.Second

type Dialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

type Client struct {
	proxy  netip.AddrPort
	dialer Dialer
}

func NewClient(proxy netip.AddrPort, dialer Dialer) (*Client, error) {
	if !proxy.IsValid() || proxy.Port() == 0 {
		return nil, errors.New("SOCKS 地址无效")
	}
	if !proxy.Addr().IsLoopback() {
		return nil, errors.New("SOCKS 地址必须是回环地址")
	}
	if dialer == nil {
		dialer = &net.Dialer{}
	}
	return &Client{proxy: proxy, dialer: dialer}, nil
}

type Target struct {
	Host string
	Port uint16
}

func TargetIP(ip netip.Addr, port uint16) Target {
	return Target{Host: ip.String(), Port: port}
}

func TargetDomain(name string, port uint16) (Target, error) {
	t := Target{Host: strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), "."), Port: port}
	if err := t.Validate(); err != nil {
		return Target{}, err
	}
	return t, nil
}

func (t Target) Validate() error {
	if t.Port == 0 {
		return errors.New("SOCKS 目标端口不能为 0")
	}
	if t.Host == "" {
		return errors.New("SOCKS 目标不能为空")
	}
	if _, err := netip.ParseAddr(t.Host); err == nil {
		return nil
	}
	if len(t.Host) > proxyproto.MaxDomainLength {
		return errors.New("SOCKS 域名过长")
	}
	for _, label := range strings.Split(t.Host, ".") {
		if label == "" || len(label) > 63 {
			return errors.New("SOCKS 域名标签无效")
		}
	}
	for i := 0; i < len(t.Host); i++ {
		c := t.Host[i]
		if c <= ' ' || c >= 0x7f || !(c == '-' || c == '.' || c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z') {
			return errors.New("SOCKS 域名包含非法字符")
		}
	}
	return nil
}

func (t Target) Address() string {
	return net.JoinHostPort(t.Host, strconv.Itoa(int(t.Port)))
}

func (c *Client) DialContext(ctx context.Context, target Target) (net.Conn, error) {
	if err := target.Validate(); err != nil {
		return nil, err
	}
	conn, err := c.connect(ctx)
	if err != nil {
		return nil, err
	}
	req := []byte{proxyproto.SOCKS5Version, proxyproto.SOCKS5CmdConnect, 0}
	req, err = appendTarget(req, target)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	if _, err := conn.Write(req); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("SOCKS CONNECT 写入失败: %w", err)
	}
	if _, err := readReply(conn); err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

func (c *Client) connect(ctx context.Context) (net.Conn, error) {
	conn, err := c.dialer.DialContext(ctx, "tcp", c.proxy.String())
	if err != nil {
		return nil, fmt.Errorf("连接本地 SOCKS 失败: %w", err)
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	deadline := time.Now().Add(handshakeTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetDeadline(deadline)
	if _, err := conn.Write([]byte{proxyproto.SOCKS5Version, 1, proxyproto.SOCKS5MethodNoAuth}); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("SOCKS 握手写入失败: %w", err)
	}
	var reply [2]byte
	if _, err := io.ReadFull(conn, reply[:]); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("SOCKS 握手读取失败: %w", err)
	}
	if reply[0] != proxyproto.SOCKS5Version {
		_ = conn.Close()
		return nil, errors.New("SOCKS 版本不匹配")
	}
	if reply[1] != proxyproto.SOCKS5MethodNoAuth {
		_ = conn.Close()
		return nil, errors.New("SOCKS 服务端不接受无认证模式")
	}
	return conn, nil
}

type ReplyError struct {
	Code byte
}

func (e *ReplyError) Error() string {
	return fmt.Sprintf("SOCKS 请求失败: %s", replyText(e.Code))
}

func replyText(code byte) string {
	switch code {
	case proxyproto.SOCKS5RepSuccess:
		return "成功"
	case proxyproto.SOCKS5RepGeneralFailure:
		return "服务器错误"
	case proxyproto.SOCKS5RepNotAllowed:
		return "连接被禁止"
	case proxyproto.SOCKS5RepNetworkUnreachable:
		return "网络不可达"
	case proxyproto.SOCKS5RepHostUnreachable:
		return "主机不可达"
	case proxyproto.SOCKS5RepConnectionRefused:
		return "连接被拒绝"
	case proxyproto.SOCKS5RepTTLExpired:
		return "TTL 过期"
	case proxyproto.SOCKS5RepCommandNotSupported:
		return "命令不支持"
	case proxyproto.SOCKS5RepAddressNotSupported:
		return "地址类型不支持"
	default:
		return fmt.Sprintf("错误码 %d", code)
	}
}

func readReply(r io.Reader) (Target, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return Target{}, fmt.Errorf("SOCKS 回复读取失败: %w", err)
	}
	if hdr[0] != proxyproto.SOCKS5Version {
		return Target{}, errors.New("SOCKS 回复版本不匹配")
	}
	if hdr[1] != proxyproto.SOCKS5RepSuccess {
		return Target{}, &ReplyError{Code: hdr[1]}
	}
	t, err := readTarget(r, hdr[3])
	if err != nil {
		return Target{}, err
	}
	var port [2]byte
	if _, err := io.ReadFull(r, port[:]); err != nil {
		return Target{}, fmt.Errorf("SOCKS 回复端口读取失败: %w", err)
	}
	t.Port = binary.BigEndian.Uint16(port[:])
	return t, nil
}

func appendTarget(buf []byte, t Target) ([]byte, error) {
	if err := t.Validate(); err != nil {
		return nil, err
	}
	if ip, err := netip.ParseAddr(t.Host); err == nil {
		if ip.Zone() != "" {
			return nil, errors.New("SOCKS 不支持带 zone 的地址")
		}
		if ip.Is4() {
			a := ip.As4()
			buf = append(buf, proxyproto.SOCKS5AtypIPv4)
			buf = append(buf, a[:]...)
		} else {
			a := ip.As16()
			buf = append(buf, proxyproto.SOCKS5AtypIPv6)
			buf = append(buf, a[:]...)
		}
	} else {
		if len(t.Host) > proxyproto.MaxDomainLength {
			return nil, errors.New("SOCKS 域名过长")
		}
		buf = append(buf, proxyproto.SOCKS5AtypDomain, byte(len(t.Host)))
		buf = append(buf, t.Host...)
	}
	buf = binary.BigEndian.AppendUint16(buf, t.Port)
	return buf, nil
}

func readTarget(r io.Reader, atyp byte) (Target, error) {
	switch atyp {
	case proxyproto.SOCKS5AtypIPv4:
		var b [4]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return Target{}, err
		}
		return Target{Host: netip.AddrFrom4(b).String()}, nil
	case proxyproto.SOCKS5AtypIPv6:
		var b [16]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return Target{}, err
		}
		return Target{Host: netip.AddrFrom16(b).String()}, nil
	case proxyproto.SOCKS5AtypDomain:
		var n [1]byte
		if _, err := io.ReadFull(r, n[:]); err != nil {
			return Target{}, err
		}
		if n[0] == 0 {
			return Target{}, errors.New("SOCKS 回复域名为空")
		}
		b := make([]byte, int(n[0]))
		if _, err := io.ReadFull(r, b); err != nil {
			return Target{}, err
		}
		return Target{Host: string(b)}, nil
	default:
		return Target{}, fmt.Errorf("SOCKS 回复地址类型未知: %d", atyp)
	}
}

type UDPAssociation struct {
	control net.Conn
	udp     net.Conn
	once    sync.Once
}

// Associate creates a SOCKS5 UDP association whose relay address is resolved
// against the local proxy. The control connection must stay open.
func (c *Client) Associate(ctx context.Context) (*UDPAssociation, error) {
	conn, err := c.connect(ctx)
	if err != nil {
		return nil, err
	}
	req := []byte{proxyproto.SOCKS5Version, proxyproto.SOCKS5CmdUDPAssociate, 0, proxyproto.SOCKS5AtypIPv4, 0, 0, 0, 0, 0, 0}
	if _, err := conn.Write(req); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("SOCKS UDP ASSOCIATE 写入失败: %w", err)
	}
	bound, err := readReply(conn)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	relayIP, err := netip.ParseAddr(bound.Host)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("SOCKS UDP 中继地址无效: %s", bound.Host)
	}
	if relayIP.IsUnspecified() {
		relayIP = c.proxy.Addr()
	}
	if bound.Port == 0 {
		_ = conn.Close()
		return nil, errors.New("SOCKS UDP 中继端口为 0")
	}
	network := "udp4"
	if !relayIP.Is4() {
		network = "udp6"
	}
	relay := net.UDPAddrFromAddrPort(netip.AddrPortFrom(relayIP, bound.Port))
	udp, err := net.DialUDP(network, nil, relay)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("连接 SOCKS UDP 中继失败: %w", err)
	}
	return &UDPAssociation{control: conn, udp: udp}, nil
}

func (u *UDPAssociation) Send(ctx context.Context, target Target, payload []byte) error {
	if err := target.Validate(); err != nil {
		return err
	}
	if len(payload) > 65507-262 {
		return errors.New("UDP 负载过大")
	}
	pkt := []byte{0, 0, 0}
	pkt, err := appendTarget(pkt, target)
	if err != nil {
		return err
	}
	pkt = append(pkt, payload...)
	if d, ok := ctx.Deadline(); ok {
		_ = u.udp.SetWriteDeadline(d)
	} else {
		_ = u.udp.SetWriteDeadline(time.Time{})
	}
	_, err = u.udp.Write(pkt)
	return err
}

// Receive reads one relayed UDP packet. The destination address is returned
// alongside a copy of the payload.
func (u *UDPAssociation) Receive(ctx context.Context, buf []byte) (Target, int, error) {
	if d, ok := ctx.Deadline(); ok {
		_ = u.udp.SetReadDeadline(d)
	} else {
		_ = u.udp.SetReadDeadline(time.Time{})
	}
	n, err := u.udp.Read(buf)
	if err != nil {
		return Target{}, 0, err
	}
	if n < 4 || buf[0] != 0 || buf[1] != 0 {
		return Target{}, 0, errors.New("SOCKS UDP 回复格式错误")
	}
	if buf[2] != 0 {
		return Target{}, 0, errors.New("不支持分片 SOCKS UDP 回复")
	}
	rd := bytes.NewReader(buf[4:n])
	t, err := readTarget(rd, buf[3])
	if err != nil {
		return Target{}, 0, err
	}
	var port [2]byte
	if _, err := io.ReadFull(rd, port[:]); err != nil {
		return Target{}, 0, err
	}
	t.Port = binary.BigEndian.Uint16(port[:])
	data, err := io.ReadAll(rd)
	if err != nil {
		return Target{}, 0, err
	}
	copy(buf, data)
	return t, len(data), nil
}

func (u *UDPAssociation) Close() error {
	var err error
	u.once.Do(func() {
		err = u.udp.Close()
		if cerr := u.control.Close(); err == nil {
			err = cerr
		}
	})
	return err
}
