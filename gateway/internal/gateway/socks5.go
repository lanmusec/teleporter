package gateway

import (
	"io"
	"net"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"

	"github.com/lanmusec/teleporter/proto"
	"github.com/lanmusec/teleporter/shared/devicecred"
	"github.com/lanmusec/teleporter/shared/proxyacl"
)

const targetDialTimeout = 10 * time.Second

// handleConnect 处理 SOCKS5 CONNECT 语义：校验目标后拨号，CONNECT 成功即
// 切换为原始字节双向转发。
func (s *proxyServer) handleConnect(stream network.Stream, st *proxyState, remote peer.ID, claims devicecred.Claims, deviceID uint64, req *protocol.ConnectRequest) {
	target := net.JoinHostPort(req.Host, strconv.Itoa(int(req.Port)))
	at := auditTarget{protocol: proxyacl.ProtocolTCP, target: target}

	ip, code, reason := st.authorize(req.Host, uint16(req.Port), proxyacl.ProtocolTCP)
	if code != protocol.ProxyError_CODE_UNSPECIFIED {
		s.auditDeny(remote, st.networkUID, &claims, deviceID, at, code, reason)
		s.writeError(stream, code, reason)
		return
	}
	addr := net.JoinHostPort(ip.String(), strconv.Itoa(int(req.Port)))
	conn, err := net.DialTimeout("tcp", addr, targetDialTimeout)
	if err != nil {
		s.auditDeny(remote, st.networkUID, &claims, deviceID, at, protocol.ProxyError_CODE_TARGET_UNREACHABLE, err.Error())
		s.writeError(stream, protocol.ProxyError_CODE_TARGET_UNREACHABLE, "target unreachable")
		return
	}
	defer conn.Close()

	if err := s.writeServer(stream, &protocol.ServerMessage{Kind: &protocol.ServerMessage_Connect{
		Connect: &protocol.ConnectResponse{},
	}}); err != nil {
		return
	}
	via := connVia(stream)
	s.auditOpen(remote, st.networkUID, &claims, deviceID, at, via)
	started := time.Now()
	up, down := relayStream(stream, conn, st.idleTimeout)
	s.auditClose(remote, st.networkUID, &claims, deviceID, at, up, down, started, via)
}

// relayStream 双向转发并按空闲超时关闭；返回客户端→目标、目标→客户端字节数。
func relayStream(stream network.Stream, conn net.Conn, idle time.Duration) (up, down uint64) {
	var last atomic.Int64
	last.Store(time.Now().UnixNano())

	done := make(chan struct{})
	go func() {
		t := time.NewTicker(time.Second)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
				if time.Since(time.Unix(0, last.Load())) > idle {
					_ = conn.Close()
					_ = stream.Close()
					return
				}
			}
		}
	}()
	defer close(done)

	type result struct {
		upload bool
		n      uint64
	}
	ch := make(chan result, 2)
	go func() {
		n, _ := io.Copy(conn, activityReader{r: stream, last: &last})
		ch <- result{upload: true, n: uint64(n)}
	}()
	go func() {
		n, _ := io.Copy(stream, activityReader{r: conn, last: &last})
		ch <- result{upload: false, n: uint64(n)}
	}()

	first := <-ch
	_ = conn.Close()
	_ = stream.Close()
	second := <-ch
	if first.upload {
		return first.n, second.n
	}
	return second.n, first.n
}

type activityReader struct {
	r    io.Reader
	last *atomic.Int64
}

func (a activityReader) Read(p []byte) (int, error) {
	n, err := a.r.Read(p)
	if n > 0 {
		a.last.Store(time.Now().UnixNano())
	}
	return n, err
}
