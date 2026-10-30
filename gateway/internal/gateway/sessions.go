package gateway

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"sort"
	"sync"
	"time"

	libp2pcrypto "github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"

	proto "github.com/lanmusec/teleporter/proto"
	"github.com/lanmusec/teleporter/shared/overlaydata"
	"github.com/lanmusec/teleporter/shared/p2p"
	"github.com/lanmusec/teleporter/shared/sessionauth"
)

const (
	sessionQueue     = 256
	firstAuthTimeout = 10 * time.Second
)

type bindingState struct {
	vip      netip.Addr
	userID   uint64
	deviceID uint64
	networks []uint64
}

type sessionStream interface {
	io.Reader
	io.Writer
	Close() error
	Reset() error
	SetReadDeadline(time.Time) error
	RemotePeer() peer.ID
	IsRelayed() bool
}

type networkSessionStream struct{ network.Stream }

func (s networkSessionStream) RemotePeer() peer.ID { return s.Stream.Conn().RemotePeer() }
func (s networkSessionStream) IsRelayed() bool     { return p2p.IsRelayed(s.Stream.Conn()) }

type clientSession struct {
	mgr    *sessionManager
	peerID peer.ID
	stream sessionStream
	queue  chan []byte
	done   chan struct{}
	once   sync.Once

	// auth fields are guarded by mgr.mu.
	auth      *sessionauth.Verified
	tag       [sessionauth.TagSize]byte
	expiresAt time.Time
	timer     *time.Timer
}

type sessionManager struct {
	log       *slog.Logger
	metrics   *gatewayMetrics
	writeTUN  func([]byte) error
	localPeer peer.ID

	directEnabled bool

	mu        sync.RWMutex
	centerPub libp2pcrypto.PubKey
	byPeer    map[peer.ID]*clientSession
	byVIP     map[netip.Addr]*clientSession
	bindings  map[peer.ID]bindingState
	revision  uint64
	closed    bool

	activeMu        sync.RWMutex
	onActiveSources func([]netip.Addr)
}

func newSessionManager(log *slog.Logger, metrics *gatewayMetrics, writeTUN func([]byte) error,
	localPeer peer.ID, centerPub libp2pcrypto.PubKey, directEnabled bool) *sessionManager {
	return &sessionManager{
		log: log, metrics: metrics, writeTUN: writeTUN, localPeer: localPeer,
		centerPub: centerPub, directEnabled: directEnabled,
		byPeer:   make(map[peer.ID]*clientSession),
		byVIP:    make(map[netip.Addr]*clientSession),
		bindings: make(map[peer.ID]bindingState),
	}
}

func (m *sessionManager) SetCenterPublicKey(pub libp2pcrypto.PubKey) {
	m.mu.Lock()
	m.centerPub = pub
	m.mu.Unlock()
}

func (m *sessionManager) SetActiveSourcesHook(fn func([]netip.Addr)) {
	m.activeMu.Lock()
	m.onActiveSources = fn
	m.activeMu.Unlock()
}

// SetState applies a center snapshot. Identity/network closure is revision
// aware so an older sync response cannot kill a session authorized by a newer
// join.
func (m *sessionManager) SetState(revision uint64, clients []*proto.OverlayClientBinding) {
	bindings := make(map[peer.ID]bindingState, len(clients))
	for _, client := range clients {
		if client == nil || len(client.GetPeerId()) == 0 {
			continue
		}
		vip, err := netip.ParseAddr(client.GetVirtualIp())
		if err != nil || !vip.Is4() {
			continue
		}
		pid := peer.ID(client.GetPeerId())
		bindings[pid] = bindingState{
			vip:      vip.Unmap(),
			userID:   client.GetUserId(),
			deviceID: client.GetDeviceId(),
			networks: append([]uint64(nil), client.GetNetworks()...),
		}
	}

	var stale []*clientSession
	m.mu.Lock()
	m.revision = revision
	m.bindings = bindings
	for pid, session := range m.byPeer {
		binding, ok := bindings[pid]
		if !ok {
			stale = append(stale, session)
			continue
		}
		if session.auth != nil && binding.vip != session.auth.VirtualIP {
			stale = append(stale, session)
			continue
		}
		if session.auth == nil || revision < session.auth.PolicyRevision {
			continue
		}
		if binding.userID != session.auth.UserID || binding.deviceID != session.auth.DeviceID {
			stale = append(stale, session)
			continue
		}
		for _, grant := range session.auth.Grants {
			if !containsNetwork(binding.networks, grant.NetworkUID) {
				stale = append(stale, session)
				break
			}
		}
	}
	m.mu.Unlock()

	for _, session := range stale {
		session.close("binding or authorization changed")
	}
	m.publishActiveSources()
}

func containsNetwork(networks []uint64, network uint64) bool {
	for _, value := range networks {
		if value == network {
			return true
		}
	}
	return false
}

func (m *sessionManager) binding(pid peer.ID) (bindingState, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	binding, ok := m.bindings[pid]
	return binding, ok
}

func (m *sessionManager) Open(stream network.Stream) {
	m.open(networkSessionStream{Stream: stream})
}

func (m *sessionManager) open(stream sessionStream) {
	relayed := stream.IsRelayed()
	if !relayed && !m.directEnabled {
		m.metrics.drop("stream_direct_disabled")
		m.log.Warn("rejecting direct overlay data stream (direct disabled)",
			"peer", stream.RemotePeer().String())
		_ = stream.Reset()
		return
	}
	pid := stream.RemotePeer()
	_ = stream.SetReadDeadline(time.Now().Add(firstAuthTimeout))
	typ, tag, body, err := overlaydata.ReadSessionFrame(stream)
	if err != nil || typ != overlaydata.TypeSessionAuth {
		m.metrics.drop("session_auth_missing")
		m.metrics.sessionAuthResult("invalid")
		_ = stream.Reset()
		return
	}
	auth, err := m.verifyAuth(pid, body)
	if err != nil {
		m.metrics.drop("session_auth_invalid")
		m.metrics.sessionAuthResult("invalid")
		_ = stream.Reset()
		return
	}
	if tag != auth.Tag {
		m.metrics.drop("session_tag_mismatch")
		m.metrics.sessionAuthResult("invalid")
		_ = stream.Reset()
		return
	}
	if reason := m.bindingAllows(pid, auth); reason != "" {
		m.metrics.drop(reason)
		m.metrics.sessionAuthResult("invalid")
		_ = stream.Reset()
		return
	}
	_ = stream.SetReadDeadline(time.Time{})

	session := &clientSession{
		mgr: m, peerID: pid, stream: stream,
		queue: make(chan []byte, sessionQueue), done: make(chan struct{}),
		auth: auth, tag: auth.Tag, expiresAt: auth.ExpiresAt,
	}

	var replaced []*clientSession
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		_ = stream.Reset()
		return
	}
	if old := m.byPeer[pid]; old != nil {
		replaced = append(replaced, old)
	}
	if old := m.byVIP[auth.VirtualIP]; old != nil && old != session {
		replaced = append(replaced, old)
	}
	m.byPeer[pid] = session
	m.byVIP[auth.VirtualIP] = session
	m.armExpiryLocked(session)
	m.mu.Unlock()

	for _, old := range replaced {
		if old != nil {
			old.close("replaced by a new authorization")
		}
	}
	m.metrics.sessionAuthResult("ok")
	m.metrics.sessions.Inc()
	m.metrics.datapathStream("client", streamPath(relayed))
	m.log.Info("overlay client session authorized",
		"peer", pid.String(), "user_id", auth.UserID, "device_id", auth.DeviceID,
		"vip", auth.VirtualIP.String(), "revision", auth.PolicyRevision,
		"path", streamPath(relayed))
	m.publishActiveSources()
	go session.writeLoop()
	go session.readLoop()
}

func (m *sessionManager) verifyAuth(pid peer.ID, body []byte) (*sessionauth.Verified, error) {
	m.mu.RLock()
	pub, local := m.centerPub, m.localPeer
	m.mu.RUnlock()
	if pub == nil {
		return nil, errors.New("center public key is not available")
	}
	auth, err := sessionauth.Decode(body)
	if err != nil {
		return nil, err
	}
	return sessionauth.Verify(pub, auth, time.Now(), pid, local)
}

// bindingAllows returns a drop reason when the signed authorization cannot be
// used with the current center binding.
func (m *sessionManager) bindingAllows(pid peer.ID, auth *sessionauth.Verified) string {
	m.mu.RLock()
	binding, ok := m.bindings[pid]
	revision := m.revision
	m.mu.RUnlock()
	if !ok {
		return "unbound_peer"
	}
	if revision < auth.PolicyRevision {
		return ""
	}
	if binding.vip != auth.VirtualIP {
		return "session_vip_mismatch"
	}
	if binding.userID != auth.UserID || binding.deviceID != auth.DeviceID {
		return "session_auth_invalid"
	}
	for _, grant := range auth.Grants {
		if !containsNetwork(binding.networks, grant.NetworkUID) {
			return "session_auth_invalid"
		}
	}
	return ""
}

func (m *sessionManager) armExpiryLocked(session *clientSession) {
	if session.timer != nil {
		session.timer.Stop()
	}
	delay := time.Until(session.expiresAt)
	if delay <= 0 {
		delay = time.Millisecond
	}
	session.timer = time.AfterFunc(delay, func() { m.expire(session) })
}

func (m *sessionManager) expire(session *clientSession) {
	m.mu.Lock()
	current := m.byPeer[session.peerID] == session
	expired := current && !time.Now().Before(session.expiresAt)
	if current && !expired {
		m.armExpiryLocked(session)
	}
	m.mu.Unlock()
	if expired {
		m.metrics.sessionAuthResult("expired")
		session.close("authorization expired")
	}
}

func (m *sessionManager) refreshAuth(session *clientSession, body []byte) string {
	auth, err := m.verifyAuth(session.peerID, body)
	if err != nil {
		return "session_auth_invalid"
	}
	if auth.Tag != session.tag {
		return "session_tag_mismatch"
	}
	if reason := m.bindingAllows(session.peerID, auth); reason != "" {
		return reason
	}
	m.mu.Lock()
	if m.byPeer[session.peerID] != session {
		m.mu.Unlock()
		return "unbound_peer"
	}
	session.auth = auth
	session.expiresAt = auth.ExpiresAt
	m.armExpiryLocked(session)
	m.mu.Unlock()
	m.metrics.sessionAuthResult("ok")
	return ""
}

func (s *clientSession) close(reason string) {
	s.once.Do(func() {
		close(s.done)
		_ = s.stream.Close()
		s.mgr.remove(s)
		s.mgr.metrics.sessions.Dec()
		s.mgr.log.Info("overlay client stream closed", "peer", s.peerID.String(), "reason", reason)
		s.mgr.publishActiveSources()
	})
}

func (m *sessionManager) remove(s *clientSession) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if s.timer != nil {
		s.timer.Stop()
		s.timer = nil
	}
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
		typ, tag, body, err := overlaydata.ReadSessionFrame(s.stream)
		if err != nil {
			return
		}
		switch typ {
		case overlaydata.TypeSessionAuth:
			if reason := s.mgr.refreshAuth(s, body); reason != "" {
				s.mgr.metrics.drop(reason)
				return
			}
		case overlaydata.TypeIPv4:
			if !s.mgr.handlePacket(s, tag, body) {
				return
			}
		default:
			s.mgr.metrics.drop("malformed_packet")
			return
		}
	}
}

// handlePacket returns false when the session must be closed.
func (m *sessionManager) handlePacket(s *clientSession, tag [sessionauth.TagSize]byte, packet []byte) bool {
	src, dst, err := packetEndpoints(packet)
	if err != nil {
		m.metrics.drop("malformed_packet")
		return true
	}
	ipProtocol, dstPort, err := packetProtocolPort(packet)
	if err != nil {
		m.metrics.drop("malformed_packet")
		return true
	}

	m.mu.RLock()
	current := m.byPeer[s.peerID] == s
	auth := s.auth
	sessionTag := s.tag
	expired := !time.Now().Before(s.expiresAt)
	m.mu.RUnlock()
	if !current || auth == nil {
		m.metrics.drop("unbound_peer")
		return true
	}
	if tag != sessionTag {
		m.metrics.drop("session_tag_mismatch")
		return true
	}
	if expired {
		m.metrics.drop("session_auth_expired")
		s.close("authorization expired")
		return false
	}
	if src != auth.VirtualIP {
		m.metrics.drop("source_spoof")
		return true
	}
	grantID, mode, allowed := auth.Allows(dst, ipProtocol, dstPort)
	if !allowed {
		m.metrics.drop("destination_denied")
		return true
	}
	m.metrics.packetsIn.Inc()
	m.metrics.bytesIn.Add(float64(len(packet)))
	if grantID > 0 {
		m.metrics.accessGrantHit(mode)
	}
	if err := m.writeTUN(packet); err != nil {
		m.log.Warn("write TUN failed", "peer", s.peerID.String(), "err", err)
		return false
	}
	return true
}

func (s *clientSession) writeLoop() {
	for {
		select {
		case <-s.done:
			return
		case packet := <-s.queue:
			if err := overlaydata.WriteSessionFrame(s.stream, overlaydata.TypeIPv4, s.tag, packet); err != nil {
				s.close("stream write failed")
				return
			}
			s.mgr.metrics.packetsOut.Inc()
			s.mgr.metrics.bytesOut.Add(float64(len(packet)))
		}
	}
}

func (m *sessionManager) activeSourcesLocked() []netip.Addr {
	now := time.Now()
	out := make([]netip.Addr, 0, len(m.byPeer))
	for _, session := range m.byPeer {
		if session.auth != nil && now.Before(session.expiresAt) {
			out = append(out, session.auth.VirtualIP)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Compare(out[j]) < 0 })
	return out
}

func (m *sessionManager) publishActiveSources() {
	m.mu.RLock()
	active := m.activeSourcesLocked()
	m.mu.RUnlock()
	m.activeMu.RLock()
	hook := m.onActiveSources
	m.activeMu.RUnlock()
	if hook != nil {
		hook(active)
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

// packetProtocolPort returns the IPv4 protocol and the destination port for
// TCP/UDP. ICMP and other protocols return port 0.
func packetProtocolPort(packet []byte) (byte, uint16, error) {
	if err := overlaydata.ValidateIPv4(packet); err != nil {
		return 0, 0, err
	}
	ihl := int(packet[0]&0x0f) * 4
	ipProtocol := packet[9]
	switch ipProtocol {
	case 6, 17:
		if len(packet) < ihl+4 {
			return 0, 0, errors.New("truncated transport header")
		}
		return ipProtocol, binary.BigEndian.Uint16(packet[ihl+2 : ihl+4]), nil
	default:
		return ipProtocol, 0, nil
	}
}

func (m *sessionManager) String() string {
	m.mu.RLock()
	n, bindings := len(m.byPeer), len(m.bindings)
	m.mu.RUnlock()
	return fmt.Sprintf("sessions=%d bindings=%d", n, bindings)
}
