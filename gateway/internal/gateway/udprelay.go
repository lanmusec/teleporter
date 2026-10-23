package gateway

import (
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"

	"github.com/lanmusec/teleporter/proto"
	"github.com/lanmusec/teleporter/shared/devicecred"
	"github.com/lanmusec/teleporter/shared/proxyacl"
	"github.com/lanmusec/teleporter/shared/proxyproto"
)

// handleUDPAssociate 在一个 libp2p stream 上承载带地址前缀的 UDP 帧。
// 每个客户端数据报独立解析/校验目标；网关使用单个未连接 UDP socket 收发，
// 支持 DNS 等一对多会话，空闲超时或 stream 关闭即回收。
func (s *proxyServer) handleUDPAssociate(stream network.Stream, st *proxyState, remote peer.ID, claims devicecred.Claims, deviceID uint64) {
	at := auditTarget{protocol: proxyacl.ProtocolUDP, target: "association"}
	if !st.udpEnabled {
		s.auditDeny(remote, st.networkUID, &claims, deviceID, at, protocol.ProxyError_CODE_UDP_DISABLED, "udp disabled")
		s.writeError(stream, protocol.ProxyError_CODE_UDP_DISABLED, "UDP ASSOCIATE is disabled")
		return
	}
	conn, err := net.ListenUDP("udp", nil)
	if err != nil {
		s.auditDeny(remote, st.networkUID, &claims, deviceID, at, protocol.ProxyError_CODE_INTERNAL, err.Error())
		s.writeError(stream, protocol.ProxyError_CODE_INTERNAL, "udp socket unavailable")
		return
	}
	defer conn.Close()

	if err := s.writeServer(stream, &protocol.ServerMessage{Kind: &protocol.ServerMessage_UdpAssociate{
		UdpAssociate: &protocol.UDPAssociateResponse{},
	}}); err != nil {
		return
	}
	via := connVia(stream)
	s.auditOpen(remote, st.networkUID, &claims, deviceID, at, via)
	started := time.Now()
	writer := &lockedStreamWriter{stream: stream}
	// 仅回传本关联已发送过目标的数据报，避免任意主机向临时端口注入。
	var allowedMu sync.Mutex
	allowed := make(map[string]bool)

	var (
		up, down atomic.Uint64
		wg       sync.WaitGroup
	)
	wg.Add(1)
	go func() {
		defer wg.Done()
		buf := make([]byte, proxyproto.MaxUDPPayload)
		for {
			n, addr, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			src := net.JoinHostPort(addr.IP.String(), strconv.Itoa(addr.Port))
			allowedMu.Lock()
			ok := allowed[src]
			allowedMu.Unlock()
			if !ok {
				continue
			}
			data := append([]byte(nil), buf[:n]...)
			if err := writer.write(&protocol.ServerMessage{Kind: &protocol.ServerMessage_UdpPacket{
				UdpPacket: &protocol.UDPPacket{
					Host: addr.IP.String(),
					Port: uint32(addr.Port),
					Data: data,
				},
			}}); err != nil {
				return
			}
			down.Add(uint64(n))
			s.metrics.udpPackets.WithLabelValues("down").Inc()
		}
	}()

	for {
		_ = stream.SetReadDeadline(time.Now().Add(st.idleTimeout))
		msg, err := proxyproto.ReadClient(stream)
		if err != nil {
			break
		}
		pkt := msg.GetUdpPacket()
		if pkt == nil {
			_ = writer.write(proxyproto.ErrorMessage(protocol.ProxyError_CODE_INVALID_REQUEST, "expected UDP packet"))
			continue
		}
		target := net.JoinHostPort(pkt.Host, strconv.Itoa(int(pkt.Port)))
		ip, code, reason := st.authorize(pkt.Host, uint16(pkt.Port), proxyacl.ProtocolUDP)
		if code != protocol.ProxyError_CODE_UNSPECIFIED {
			s.auditDeny(remote, st.networkUID, &claims, deviceID,
				auditTarget{protocol: proxyacl.ProtocolUDP, target: target}, code, reason)
			_ = writer.write(proxyproto.ErrorMessage(code, reason))
			continue
		}
		if _, err := conn.WriteToUDP(pkt.Data, &net.UDPAddr{IP: ip, Port: int(pkt.Port)}); err != nil {
			_ = writer.write(proxyproto.ErrorMessage(protocol.ProxyError_CODE_INTERNAL, "udp send failed"))
			continue
		}
		allowedMu.Lock()
		allowed[net.JoinHostPort(ip.String(), strconv.Itoa(int(pkt.Port)))] = true
		allowedMu.Unlock()
		up.Add(uint64(len(pkt.Data)))
		s.metrics.udpPackets.WithLabelValues("up").Inc()
	}

	_ = conn.Close()
	wg.Wait()
	s.auditClose(remote, st.networkUID, &claims, deviceID, at, up.Load(), down.Load(), started, via)
}

// lockedStreamWriter 串行化 UDP 回程帧与错误帧，避免并发写坏帧边界。
type lockedStreamWriter struct {
	mu     sync.Mutex
	stream network.Stream
}

func (w *lockedStreamWriter) write(m *protocol.ServerMessage) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	_ = w.stream.SetWriteDeadline(time.Now().Add(10 * time.Second))
	return proxyproto.WriteServer(w.stream, m)
}
