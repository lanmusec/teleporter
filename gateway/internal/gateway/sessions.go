package gateway

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"sync"

	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"

	proto "github.com/lanmusec/teleporter/proto"
	"github.com/lanmusec/teleporter/shared/overlaydata"
	"github.com/lanmusec/teleporter/shared/p2p"
)

const sessionQueue = 256

type clientSession struct {
	mgr    *sessionManager
	peerID peer.ID
	stream network.Stream
	queue  chan []byte
	done   chan struct{}
	once   sync.Once
}

type sessionManager struct {
	log      *slog.Logger
	metrics  *gatewayMetrics
	writeTUN func([]byte) error

	mu       sync.RWMutex
	byPeer   map[peer.ID]*clientSession
	byVIP    map[netip.Addr]*clientSession
	bindings map[peer.ID]netip.Addr
	prefixes []netip.Prefix
	// accessGrantReals are the enabled real access grant /32s owned by this gateway.
	// They are admitted without DNAT; nftables still enforces the access grant ACL.
	accessGrantReals map[netip.Addr]struct{}
	closed           bool
}

func newSessionManager(log *slog.Logger, metrics *gatewayMetrics, writeTUN func([]byte) error) *sessionManager {
	return &sessionManager{
		log:              log,
		metrics:          metrics,
		writeTUN:         writeTUN,
		byPeer:           make(map[peer.ID]*clientSession),
		byVIP:            make(map[netip.Addr]*clientSession),
		bindings:         make(map[peer.ID]netip.Addr),
		accessGrantReals: make(map[netip.Addr]struct{}),
	}
}

// SetState updates the allowed destination prefixes, enabled real access grants and
// the peer -> VIP bindings from the latest center snapshot. Sessions for peers
// that are no longer bound are closed immediately.
func (m *sessionManager) SetState(prefixes []netip.Prefix, clients []*proto.OverlayClientBinding, accessGrants []*proto.OverlayGatewayAccessGrant) {
	bindings := make(map[peer.ID]netip.Addr, len(clients))
	for _, c := range clients {
		if c == nil || len(c.GetPeerId()) == 0 || c.GetVirtualIp() == "" {
			continue
		}
		addr, err := netip.ParseAddr(c.GetVirtualIp())
		if err != nil || !addr.Is4() {
			continue
		}
		bindings[peer.ID(c.GetPeerId())] = addr.Unmap()
	}
	accessGrantReals := make(map[netip.Addr]struct{}, len(accessGrants))
	for _, accessGrant := range accessGrants {
		if accessGrant == nil || !accessGrant.GetEnabled() {
			continue
		}
		addr, err := netip.ParseAddr(strings.TrimSpace(accessGrant.GetRealAddress()))
		if err != nil || !addr.Is4() {
			continue
		}
		accessGrantReals[addr.Unmap()] = struct{}{}
	}

	var stale []*clientSession
	m.mu.Lock()
	m.prefixes = append([]netip.Prefix(nil), prefixes...)
	m.accessGrantReals = accessGrantReals
	m.bindings = bindings
	for pid, s := range m.byPeer {
		vip, ok := bindings[pid]
		if !ok {
			stale = append(stale, s)
			continue
		}
		m.vipSetLocked(s, vip)
	}
	m.mu.Unlock()
	for _, s := range stale {
		s.close("binding removed")
	}
}

func (m *sessionManager) vipSetLocked(s *clientSession, vip netip.Addr) {
	for addr, existing := range m.byVIP {
		if existing == s && addr != vip {
			delete(m.byVIP, addr)
		}
	}
	if vip.IsValid() {
		m.byVIP[vip] = s
	}
}

func (m *sessionManager) binding(pid peer.ID) (netip.Addr, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	s := m.byPeer[pid]
	if s == nil {
		return netip.Addr{}, false
	}
	for addr, existing := range m.byVIP {
		if existing == s {
			return addr, true
		}
	}
	return netip.Addr{}, false
}

func (m *sessionManager) destinationAllowed(dst netip.Addr) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, p := range m.prefixes {
		if p.Contains(dst) {
			return true
		}
	}
	_, ok := m.accessGrantReals[dst]
	return ok
}

// Open registers a new relayed data stream. An existing stream for the same
// peer is replaced.
func (m *sessionManager) Open(stream network.Stream) {
	if !p2p.IsRelayed(stream.Conn()) {
		m.metrics.drop("stream_not_relayed")
		m.log.Warn("rejecting non-relayed overlay data stream", "peer", stream.Conn().RemotePeer().String())
		stream.Reset()
		return
	}
	pid := stream.Conn().RemotePeer()
	s := &clientSession{
		mgr:    m,
		peerID: pid,
		stream: stream,
		queue:  make(chan []byte, sessionQueue),
		done:   make(chan struct{}),
	}

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		stream.Reset()
		return
	}
	old := m.byPeer[pid]
	carried := m.bindings[pid]
	if !carried.IsValid() && old != nil {
		for vip, existing := range m.byVIP {
			if existing == old {
				carried = vip
				break
			}
		}
	}
	m.byPeer[pid] = s
	if carried.IsValid() {
		m.vipSetLocked(s, carried)
	}
	m.mu.Unlock()
	if old != nil {
		old.close("replaced by a new stream")
	}

	m.metrics.sessions.Inc()
	m.log.Info("overlay client stream opened", "peer", pid.String())
	go s.writeLoop()
	go s.readLoop()
}

func (s *clientSession) close(reason string) {
	s.once.Do(func() {
		close(s.done)
		_ = s.stream.Close()
		s.mgr.remove(s)
		s.mgr.metrics.sessions.Dec()
		s.mgr.log.Info("overlay client stream closed", "peer", s.peerID.String(), "reason", reason)
	})
}

func (m *sessionManager) remove(s *clientSession) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.byPeer[s.peerID] == s {
		delete(m.byPeer, s.peerID)
	}
	for addr, existing := range m.byVIP {
		if existing == s {
			delete(m.byVIP, addr)
		}
	}
}

func (s *clientSession) readLoop() {
	defer s.close("read loop ended")
	for {
		packet, err := overlaydata.ReadFrame(s.stream)
		if err != nil {
			return
		}
		s.mgr.metrics.packetsIn.Inc()
		s.mgr.metrics.bytesIn.Add(float64(len(packet)))

		vip, ok := s.mgr.binding(s.peerID)
		if !ok {
			s.mgr.metrics.drop("unbound_peer")
			continue
		}
		src, dst, err := packetEndpoints(packet)
		if err != nil {
			s.mgr.metrics.drop("malformed_packet")
			continue
		}
		if src != vip {
			s.mgr.metrics.drop("source_spoof")
			continue
		}
		if !s.mgr.destinationAllowed(dst) {
			s.mgr.metrics.drop("destination_not_mapped")
			continue
		}
		if err := s.mgr.writeTUN(packet); err != nil {
			s.mgr.log.Warn("write TUN failed", "peer", s.peerID.String(), "err", err)
			return
		}
	}
}

func (s *clientSession) writeLoop() {
	for {
		select {
		case <-s.done:
			return
		case packet := <-s.queue:
			if err := overlaydata.WriteFrame(s.stream, packet); err != nil {
				s.close("stream write failed")
				return
			}
			s.mgr.metrics.packetsOut.Inc()
			s.mgr.metrics.bytesOut.Add(float64(len(packet)))
		}
	}
}

// RouteTUN sends a return packet to the one session bound to its destination
// VIP. It never broadcasts.
func (m *sessionManager) RouteTUN(packet []byte) {
	_, dst, err := packetEndpoints(packet)
	if err != nil {
		m.metrics.drop("malformed_return")
		return
	}
	m.mu.RLock()
	s := m.byVIP[dst]
	m.mu.RUnlock()
	if s == nil {
		m.metrics.drop("no_session_for_vip")
		return
	}
	select {
	case s.queue <- append([]byte(nil), packet...):
	case <-s.done:
	default:
		m.metrics.drop("session_queue_full")
	}
}

func (m *sessionManager) Close() {
	m.mu.Lock()
	m.closed = true
	sessions := make([]*clientSession, 0, len(m.byPeer))
	for _, s := range m.byPeer {
		sessions = append(sessions, s)
	}
	m.mu.Unlock()
	for _, s := range sessions {
		s.close("gateway shutdown")
	}
}

func (m *sessionManager) Count() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.byPeer)
}

func packetEndpoints(packet []byte) (netip.Addr, netip.Addr, error) {
	if err := overlaydata.ValidateIPv4(packet); err != nil {
		return netip.Addr{}, netip.Addr{}, err
	}
	src := netip.AddrFrom4([4]byte{packet[12], packet[13], packet[14], packet[15]})
	dst := netip.AddrFrom4([4]byte{packet[16], packet[17], packet[18], packet[19]})
	if !src.Is4() || !dst.Is4() {
		return netip.Addr{}, netip.Addr{}, errors.New("not IPv4")
	}
	return src, dst, nil
}

func (m *sessionManager) String() string {
	m.mu.RLock()
	n, prefixes, accessGrants := len(m.byPeer), len(m.prefixes), len(m.accessGrantReals)
	m.mu.RUnlock()
	return fmt.Sprintf("sessions=%d prefixes=%d real_access_grants=%d", n, prefixes, accessGrants)
}
