package engine

import (
	"context"
	"io"

	"github.com/lanmusec/teleporter/client-pc/engine/gateway"
	"github.com/lanmusec/teleporter/client-pc/engine/socks5"
	protocol "github.com/lanmusec/teleporter/proto"
)

// countingDialer 包装网关 dialer，累计应用侧上下行字节供 status/traffic 事件。
type countingDialer struct {
	engine *Engine
	inner  *gateway.Dialer
}

func (d *countingDialer) DialTCP(ctx context.Context, host string, port uint16) (io.ReadWriteCloser, error) {
	stream, err := d.inner.DialTCP(ctx, host, port)
	if err != nil {
		return nil, err
	}
	return &countingStream{ReadWriteCloser: stream, engine: d.engine}, nil
}

func (d *countingDialer) OpenUDP(ctx context.Context) (socks5.UDPAssociation, error) {
	if !d.engine.udpEnabled {
		return nil, &gateway.ProxyError{
			Code:    protocol.ProxyError_CODE_UDP_DISABLED,
			Message: "UDP is disabled in client settings",
		}
	}
	assoc, err := d.inner.OpenUDP(ctx)
	if err != nil {
		return nil, err
	}
	return &countingUDP{inner: assoc, engine: d.engine}, nil
}

type countingStream struct {
	io.ReadWriteCloser
	engine *Engine
}

func (s *countingStream) Read(p []byte) (int, error) {
	n, err := s.ReadWriteCloser.Read(p)
	if n > 0 {
		s.engine.trafficDown.Add(uint64(n))
	}
	return n, err
}

func (s *countingStream) Write(p []byte) (int, error) {
	n, err := s.ReadWriteCloser.Write(p)
	if n > 0 {
		s.engine.trafficUp.Add(uint64(n))
	}
	return n, err
}

type countingUDP struct {
	inner  socks5.UDPAssociation
	engine *Engine
}

func (u *countingUDP) Send(host string, port uint16, data []byte) error {
	if err := u.inner.Send(host, port, data); err != nil {
		return err
	}
	u.engine.trafficUp.Add(uint64(len(data)))
	return nil
}

func (u *countingUDP) Receive() (string, uint16, []byte, error) {
	host, port, data, err := u.inner.Receive()
	if err == nil && len(data) > 0 {
		u.engine.trafficDown.Add(uint64(len(data)))
	}
	return host, port, data, err
}

func (u *countingUDP) Close() error { return u.inner.Close() }
