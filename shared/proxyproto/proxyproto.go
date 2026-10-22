// Package proxyproto 实现代理数据面协议的握手帧编解码、消息校验、
// SOCKS5 常量与错误码映射。CONNECT 成功后同一 stream 切换为原始字节流。
package proxyproto

import (
	"errors"
	"fmt"
	"io"
	"net"
	"strings"

	msgio "github.com/libp2p/go-msgio"
	"google.golang.org/protobuf/proto"

	protocol "github.com/lanmusec/teleporter/proto"
)

const (
	// ID 是代理数据面协议的 libp2p 协议名。
	ID = protocol.ProxyID
	// MaxFrameSize 是握手/UDP 帧上限；CONNECT 后的数据流不受此限制。
	MaxFrameSize = 1 << 20
	// MaxUDPPayload 是单个 UDP 数据报的最大载荷（IPv4 UDP 上限）。
	MaxUDPPayload = 65507
	// MaxDomainLength 是域名目标的长度上限。
	MaxDomainLength = 253
)

// SOCKS5 常量（RFC 1928）。
const (
	SOCKS5Version = 0x05

	SOCKS5MethodNoAuth       = 0x00
	SOCKS5MethodNoAcceptable = 0xff

	SOCKS5CmdConnect      = 0x01
	SOCKS5CmdBind         = 0x02
	SOCKS5CmdUDPAssociate = 0x03

	SOCKS5AtypIPv4   = 0x01
	SOCKS5AtypDomain = 0x03
	SOCKS5AtypIPv6   = 0x04

	SOCKS5RepSuccess             = 0x00
	SOCKS5RepGeneralFailure      = 0x01
	SOCKS5RepNotAllowed          = 0x02
	SOCKS5RepNetworkUnreachable  = 0x03
	SOCKS5RepHostUnreachable     = 0x04
	SOCKS5RepConnectionRefused   = 0x05
	SOCKS5RepTTLExpired          = 0x06
	SOCKS5RepCommandNotSupported = 0x07
	SOCKS5RepAddressNotSupported = 0x08
)

var (
	ErrInvalidMessage = errors.New("proxyproto: invalid message")
	ErrFrameTooLarge  = errors.New("proxyproto: frame too large")
	ErrFrameTruncated = errors.New("proxyproto: truncated frame")
)

// ReadClient 读取并校验一条 ClientMessage。
func ReadClient(r io.Reader) (*protocol.ClientMessage, error) {
	b, err := readFrame(r)
	if err != nil {
		return nil, err
	}
	m := &protocol.ClientMessage{}
	if err := proto.Unmarshal(b, m); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidMessage, err)
	}
	if err := ValidateClient(m); err != nil {
		return nil, err
	}
	return m, nil
}

// ReadServer 读取并校验一条 ServerMessage。
func ReadServer(r io.Reader) (*protocol.ServerMessage, error) {
	b, err := readFrame(r)
	if err != nil {
		return nil, err
	}
	m := &protocol.ServerMessage{}
	if err := proto.Unmarshal(b, m); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidMessage, err)
	}
	if err := ValidateServer(m); err != nil {
		return nil, err
	}
	return m, nil
}

// WriteClient 校验并写入一条 ClientMessage。
func WriteClient(w io.Writer, m *protocol.ClientMessage) error {
	if err := ValidateClient(m); err != nil {
		return err
	}
	return writeFrame(w, m)
}

// WriteServer 校验并写入一条 ServerMessage。
func WriteServer(w io.Writer, m *protocol.ServerMessage) error {
	if err := ValidateServer(m); err != nil {
		return err
	}
	return writeFrame(w, m)
}

// ErrorMessage 构造代理错误响应。
func ErrorMessage(code protocol.ProxyError_Code, message string) *protocol.ServerMessage {
	return &protocol.ServerMessage{
		Kind: &protocol.ServerMessage_Error{Error: &protocol.ProxyError{Code: code, Message: message}},
	}
}

// SOCKS5Reply 把代理错误码映射为本地 SOCKS5 REP，供 engine 回复应用。
func SOCKS5Reply(code protocol.ProxyError_Code) byte {
	switch code {
	case protocol.ProxyError_CODE_TARGET_UNREACHABLE:
		return SOCKS5RepHostUnreachable
	case protocol.ProxyError_CODE_UDP_DISABLED:
		return SOCKS5RepCommandNotSupported
	case protocol.ProxyError_CODE_UNSPECIFIED, protocol.ProxyError_CODE_INVALID_REQUEST, protocol.ProxyError_CODE_INTERNAL:
		return SOCKS5RepGeneralFailure
	default:
		return SOCKS5RepNotAllowed
	}
}

// ValidateClient 校验客户端消息的必填字段与 UDP 载荷上限。
func ValidateClient(m *protocol.ClientMessage) error {
	if m == nil || m.Kind == nil {
		return fmt.Errorf("%w: missing kind", ErrInvalidMessage)
	}
	switch k := m.Kind.(type) {
	case *protocol.ClientMessage_Auth:
		if k.Auth == nil {
			return fmt.Errorf("%w: missing auth", ErrInvalidMessage)
		}
		if len(k.Auth.Credential) == 0 || k.Auth.Network == 0 || k.Auth.Timestamp == 0 || len(k.Auth.Signature) == 0 {
			return fmt.Errorf("%w: auth requires credential/network/timestamp/signature", ErrInvalidMessage)
		}
	case *protocol.ClientMessage_Connect:
		if k.Connect == nil {
			return fmt.Errorf("%w: missing connect", ErrInvalidMessage)
		}
		if err := validateTarget(k.Connect.Host, k.Connect.Port); err != nil {
			return err
		}
	case *protocol.ClientMessage_UdpAssociate:
		if k.UdpAssociate == nil {
			return fmt.Errorf("%w: missing udp_associate", ErrInvalidMessage)
		}
	case *protocol.ClientMessage_UdpPacket:
		if err := validateUDPPacket(k.UdpPacket); err != nil {
			return err
		}
	default:
		return fmt.Errorf("%w: unknown client message", ErrInvalidMessage)
	}
	return nil
}

// ValidateServer 校验服务端消息与错误码取值范围。
func ValidateServer(m *protocol.ServerMessage) error {
	if m == nil || m.Kind == nil {
		return fmt.Errorf("%w: missing kind", ErrInvalidMessage)
	}
	switch k := m.Kind.(type) {
	case *protocol.ServerMessage_Auth:
		if k.Auth == nil {
			return fmt.Errorf("%w: missing auth", ErrInvalidMessage)
		}
	case *protocol.ServerMessage_Connect:
		if k.Connect == nil {
			return fmt.Errorf("%w: missing connect", ErrInvalidMessage)
		}
	case *protocol.ServerMessage_UdpAssociate:
		if k.UdpAssociate == nil {
			return fmt.Errorf("%w: missing udp_associate", ErrInvalidMessage)
		}
	case *protocol.ServerMessage_UdpPacket:
		if err := validateUDPPacket(k.UdpPacket); err != nil {
			return err
		}
	case *protocol.ServerMessage_Error:
		if k.Error == nil {
			return fmt.Errorf("%w: missing error", ErrInvalidMessage)
		}
		if k.Error.Code <= protocol.ProxyError_CODE_UNSPECIFIED || k.Error.Code > protocol.ProxyError_CODE_INTERNAL {
			return fmt.Errorf("%w: error code %d out of range", ErrInvalidMessage, k.Error.Code)
		}
	default:
		return fmt.Errorf("%w: unknown server message", ErrInvalidMessage)
	}
	return nil
}

func validateTarget(host string, port uint32) error {
	host = strings.TrimSpace(host)
	if host == "" {
		return fmt.Errorf("%w: empty host", ErrInvalidMessage)
	}
	if port == 0 || port > 65535 {
		return fmt.Errorf("%w: invalid port %d", ErrInvalidMessage, port)
	}
	if net.ParseIP(host) == nil && len(host) > MaxDomainLength {
		return fmt.Errorf("%w: domain too long", ErrInvalidMessage)
	}
	return nil
}

func validateUDPPacket(p *protocol.UDPPacket) error {
	if p == nil {
		return fmt.Errorf("%w: missing udp_packet", ErrInvalidMessage)
	}
	if err := validateTarget(p.Host, p.Port); err != nil {
		return err
	}
	if len(p.Data) > MaxUDPPayload {
		return fmt.Errorf("%w: udp payload %d exceeds %d", ErrInvalidMessage, len(p.Data), MaxUDPPayload)
	}
	return nil
}

func readFrame(r io.Reader) ([]byte, error) {
	b, err := msgio.NewVarintReaderSize(r, MaxFrameSize).ReadMsg()
	switch {
	case errors.Is(err, msgio.ErrMsgTooLarge):
		return nil, ErrFrameTooLarge
	case errors.Is(err, io.ErrUnexpectedEOF):
		return nil, ErrFrameTruncated
	case err != nil:
		return nil, err
	}
	if len(b) == 0 {
		return nil, fmt.Errorf("%w: empty frame", ErrInvalidMessage)
	}
	return b, nil
}

func writeFrame(w io.Writer, m proto.Message) error {
	b, err := proto.Marshal(m)
	if err != nil {
		return fmt.Errorf("proxyproto: marshal: %w", err)
	}
	if err := msgio.NewVarintWriter(w).WriteMsg(b); err != nil {
		return fmt.Errorf("proxyproto: write frame: %w", err)
	}
	return nil
}
