package proxyproto

import (
	"bytes"
	"encoding/binary"
	"errors"
	"strings"
	"testing"
	"testing/iotest"

	protocol "github.com/lanmusec/teleporter/proto"
)

func authClient() *protocol.ClientMessage {
	return &protocol.ClientMessage{Kind: &protocol.ClientMessage_Auth{Auth: &protocol.AuthRequest{
		Credential: []byte("credential"),
		Network:    7,
		Timestamp:  1_700_000_000,
		Signature:  []byte("signature"),
	}}}
}

func TestClientRoundTrip(t *testing.T) {
	cases := []*protocol.ClientMessage{
		authClient(),
		{Kind: &protocol.ClientMessage_Connect{Connect: &protocol.ConnectRequest{Host: "example.com", Port: 443}}},
		{Kind: &protocol.ClientMessage_Connect{Connect: &protocol.ConnectRequest{Host: "2001:db8::1", Port: 80}}},
		{Kind: &protocol.ClientMessage_UdpAssociate{UdpAssociate: &protocol.UDPAssociateRequest{}}},
		{Kind: &protocol.ClientMessage_UdpPacket{UdpPacket: &protocol.UDPPacket{Host: "1.1.1.1", Port: 53, Data: []byte("dns")}}},
	}
	for i, want := range cases {
		var buf bytes.Buffer
		if err := WriteClient(&buf, want); err != nil {
			t.Fatalf("case %d write: %v", i, err)
		}
		got, err := ReadClient(iotest.OneByteReader(&buf))
		if err != nil {
			t.Fatalf("case %d read: %v", i, err)
		}
		if got.String() != want.String() {
			t.Fatalf("case %d roundtrip mismatch:\n got %v\nwant %v", i, got, want)
		}
	}
}

func TestServerRoundTrip(t *testing.T) {
	cases := []*protocol.ServerMessage{
		{Kind: &protocol.ServerMessage_Auth{Auth: &protocol.AuthResponse{PolicyRevision: 9, UdpEnabled: true, MaxStreams: 64}}},
		{Kind: &protocol.ServerMessage_Connect{Connect: &protocol.ConnectResponse{}}},
		{Kind: &protocol.ServerMessage_UdpAssociate{UdpAssociate: &protocol.UDPAssociateResponse{}}},
		{Kind: &protocol.ServerMessage_UdpPacket{UdpPacket: &protocol.UDPPacket{Host: "8.8.8.8", Port: 53, Data: []byte("resp")}}},
		ErrorMessage(protocol.ProxyError_CODE_ACL_DENIED, "denied"),
	}
	for i, want := range cases {
		var buf bytes.Buffer
		if err := WriteServer(&buf, want); err != nil {
			t.Fatalf("case %d write: %v", i, err)
		}
		got, err := ReadServer(&buf)
		if err != nil {
			t.Fatalf("case %d read: %v", i, err)
		}
		if got.String() != want.String() {
			t.Fatalf("case %d roundtrip mismatch:\n got %v\nwant %v", i, got, want)
		}
	}
}

func TestReadFramesErrors(t *testing.T) {
	t.Run("too large", func(t *testing.T) {
		var buf bytes.Buffer
		buf.Write(binary.AppendUvarint(nil, MaxFrameSize+1))
		if _, err := ReadClient(&buf); !errors.Is(err, ErrFrameTooLarge) {
			t.Fatalf("err = %v, want ErrFrameTooLarge", err)
		}
	})
	t.Run("truncated body", func(t *testing.T) {
		var buf bytes.Buffer
		buf.Write(binary.AppendUvarint(nil, 16))
		buf.Write([]byte{1, 2, 3})
		if _, err := ReadClient(&buf); !errors.Is(err, ErrFrameTruncated) {
			t.Fatalf("err = %v, want ErrFrameTruncated", err)
		}
	})
	t.Run("truncated prefix", func(t *testing.T) {
		var buf bytes.Buffer
		buf.WriteByte(0x80)
		if _, err := ReadClient(&buf); !errors.Is(err, ErrFrameTruncated) {
			t.Fatalf("err = %v, want ErrFrameTruncated", err)
		}
	})
	t.Run("empty frame", func(t *testing.T) {
		var buf bytes.Buffer
		buf.WriteByte(0)
		if _, err := ReadClient(&buf); !errors.Is(err, ErrInvalidMessage) {
			t.Fatalf("err = %v, want ErrInvalidMessage", err)
		}
	})
}

func TestValidateClient(t *testing.T) {
	cases := map[string]*protocol.ClientMessage{
		"nil":      nil,
		"no kind":  {},
		"auth":     {Kind: &protocol.ClientMessage_Auth{Auth: &protocol.AuthRequest{Credential: []byte("x")}}},
		"connect":  {Kind: &protocol.ClientMessage_Connect{Connect: &protocol.ConnectRequest{Host: "", Port: 443}}},
		"port":     {Kind: &protocol.ClientMessage_Connect{Connect: &protocol.ConnectRequest{Host: "example.com", Port: 70000}}},
		"udp data": {Kind: &protocol.ClientMessage_UdpPacket{UdpPacket: &protocol.UDPPacket{Host: "1.1.1.1", Port: 53, Data: make([]byte, MaxUDPPayload+1)}}},
	}
	for name, m := range cases {
		if err := ValidateClient(m); !errors.Is(err, ErrInvalidMessage) {
			t.Errorf("%s = %v, want ErrInvalidMessage", name, err)
		}
	}
}

func TestValidateServerErrorCode(t *testing.T) {
	for _, code := range []protocol.ProxyError_Code{protocol.ProxyError_CODE_UNSPECIFIED, protocol.ProxyError_Code(99)} {
		m := &protocol.ServerMessage{Kind: &protocol.ServerMessage_Error{Error: &protocol.ProxyError{Code: code}}}
		if err := ValidateServer(m); !errors.Is(err, ErrInvalidMessage) {
			t.Errorf("code %d = %v, want ErrInvalidMessage", code, err)
		}
	}
}

func TestErrorMessage(t *testing.T) {
	m := ErrorMessage(protocol.ProxyError_CODE_UDP_DISABLED, "udp off")
	if got := m.GetError(); got == nil || got.Code != protocol.ProxyError_CODE_UDP_DISABLED || got.Message != "udp off" {
		t.Fatalf("error message = %v", got)
	}
}

func TestSOCKS5Reply(t *testing.T) {
	cases := map[protocol.ProxyError_Code]byte{
		protocol.ProxyError_CODE_UNSPECIFIED:        SOCKS5RepGeneralFailure,
		protocol.ProxyError_CODE_INVALID_REQUEST:    SOCKS5RepGeneralFailure,
		protocol.ProxyError_CODE_INTERNAL:           SOCKS5RepGeneralFailure,
		protocol.ProxyError_CODE_UNAUTHENTICATED:    SOCKS5RepNotAllowed,
		protocol.ProxyError_CODE_NETWORK_FORBIDDEN:  SOCKS5RepNotAllowed,
		protocol.ProxyError_CODE_ACL_DENIED:         SOCKS5RepNotAllowed,
		protocol.ProxyError_CODE_EGRESS_DENIED:      SOCKS5RepNotAllowed,
		protocol.ProxyError_CODE_TARGET_UNREACHABLE: SOCKS5RepHostUnreachable,
		protocol.ProxyError_CODE_UDP_DISABLED:       SOCKS5RepCommandNotSupported,
	}
	for code, want := range cases {
		if got := SOCKS5Reply(code); got != want {
			t.Errorf("SOCKS5Reply(%v) = %#x, want %#x", code, got, want)
		}
	}
}

func TestDomainLength(t *testing.T) {
	host := strings.Repeat("a", MaxDomainLength+1)
	m := &protocol.ClientMessage{Kind: &protocol.ClientMessage_Connect{Connect: &protocol.ConnectRequest{Host: host, Port: 80}}}
	if err := ValidateClient(m); !errors.Is(err, ErrInvalidMessage) {
		t.Fatalf("long domain = %v, want ErrInvalidMessage", err)
	}
}
