package datapath

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"

	"github.com/lanmusec/teleporter/porter/nethelper/internal/dnsproxy"
)

// serveDNSTCP handles DNS-over-TCP connections addressed to the fixed DNS
// service address. Each connection may carry multiple length-prefixed queries.
func (t *Tunnel) serveDNSTCP(conn net.Conn) {
	var length [2]byte
	for {
		_ = conn.SetReadDeadline(time.Now().Add(dnsTCPTimeout))
		if _, err := io.ReadFull(conn, length[:]); err != nil {
			return
		}
		n := int(binary.BigEndian.Uint16(length[:]))
		if n == 0 || n > dnsTCPQuerySize {
			t.stats.dnsErrors.Add(1)
			return
		}
		query := make([]byte, n)
		_ = conn.SetReadDeadline(time.Now().Add(dnsTCPTimeout))
		if _, err := io.ReadFull(conn, query); err != nil {
			return
		}
		resp := t.exchangeDNS(query)
		if resp == nil {
			return
		}
		if len(resp) > 65535 {
			resp = dnsproxy.ErrorResponse(query)
			if resp == nil {
				return
			}
		}
		out := make([]byte, 2+len(resp))
		binary.BigEndian.PutUint16(out[:2], uint16(len(resp)))
		copy(out[2:], resp)
		_ = conn.SetWriteDeadline(time.Now().Add(dnsTCPTimeout))
		if _, err := conn.Write(out); err != nil {
			return
		}
	}
}

// serveDNSUDP handles DNS datagrams addressed to the fixed DNS service
// address. The forwarder endpoint is connected back to the originating client.
func (t *Tunnel) serveDNSUDP(req *udp.ForwarderRequest) {
	var wq waiter.Queue
	ep, udpErr := req.CreateEndpoint(&wq)
	if udpErr != nil {
		t.log.Debug("TUN DNS endpoint failed", "err", udpErr.String())
		return
	}
	conn := gonet.NewUDPConn(&wq, ep)
	defer conn.Close()
	stop := context.AfterFunc(t.ctx, func() { _ = conn.Close() })
	defer stop()

	buf := make([]byte, dnsUDPBufferSize)
	for {
		_ = conn.SetReadDeadline(time.Now().Add(dnsIdleTimeout))
		n, err := conn.Read(buf)
		if err != nil {
			return
		}
		if n == 0 {
			continue
		}
		query := append([]byte(nil), buf[:n]...)
		resp := t.exchangeDNS(query)
		if resp == nil {
			continue
		}
		if len(resp) > 65507 {
			resp = dnsproxy.ErrorResponse(query)
			if resp == nil {
				continue
			}
		}
		_ = conn.SetWriteDeadline(time.Now().Add(dnsQueryTimeout))
		if _, err := conn.Write(resp); err != nil {
			return
		}
	}
}

func (t *Tunnel) exchangeDNS(query []byte) []byte {
	t.stats.dnsQueries.Add(1)
	ctx, cancel := context.WithTimeout(t.ctx, dnsQueryTimeout)
	defer cancel()
	resp, err := t.handler.Handle(ctx, query)
	if err != nil {
		t.stats.dnsErrors.Add(1)
		return nil
	}
	if len(resp) == 0 {
		t.stats.dnsErrors.Add(1)
		return dnsproxy.ErrorResponse(query)
	}
	return resp
}
