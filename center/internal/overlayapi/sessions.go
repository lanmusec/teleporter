package overlayapi

import (
	"net/netip"
	"slices"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"

	protocol "github.com/lanmusec/teleporter/proto"
	"github.com/lanmusec/teleporter/shared/sessionauth"
)

type sessionState struct {
	peerID    peer.ID
	userID    uint64
	deviceID  uint64
	tag       [sessionauth.TagSize]byte
	virtualIP netip.Addr
	createdAt time.Time
	lastSeen  time.Time
	expiresAt time.Time
}

func (c *Controller) newSessionLocked(binding *clientBinding, now time.Time) (*sessionState, *Error) {
	tag, err := sessionauth.NewTag()
	if err != nil {
		return nil, newError(protocol.OverlayError_CODE_INTERNAL, "generate session tag: %v", err)
	}
	session := &sessionState{
		peerID:    binding.peerID,
		userID:    binding.userID,
		deviceID:  binding.deviceID,
		tag:       tag,
		virtualIP: binding.virtualIP,
		createdAt: now,
		lastSeen:  now,
		expiresAt: now.Add(sessionauth.TTL(c.renew)),
	}
	c.sessions[binding.peerID] = session
	return session, nil
}

// requireSessionLocked validates the session tag and the authenticated identity.
// It re-adopts a session after a center restart only when the binding is exactly
// the same user/device; an old account on the same peer must not reclaim it.
func (c *Controller) requireSessionLocked(identity Identity, tag []byte, now time.Time) (*sessionState, *Error) {
	binding := c.clients[identity.PeerID]
	if binding == nil {
		// The binding can be gone after release, lease expiry, or state loss.
		// Report an expired lease so the engine re-joins with a fresh tag
		// instead of treating this as an authentication failure.
		return nil, newError(protocol.OverlayError_CODE_LEASE_EXPIRED, "overlay binding expired; rejoin required")
	}
	if len(tag) != sessionauth.TagSize {
		return nil, newError(protocol.OverlayError_CODE_INVALID_REQUEST, "session_tag is required")
	}
	session := c.sessions[identity.PeerID]
	if session == nil {
		// A center restart drops sessions but keeps bindings. Adopt only when
		// the authenticated identity is exactly the binding's current identity;
		// member removal still shrinks the binding in Sync/Heartbeat.
		if binding.userID != identity.UserID || binding.deviceID != identity.DeviceID {
			return nil, newError(protocol.OverlayError_CODE_SESSION_SUPERSEDED,
				"this peer id is active in another session")
		}
		var adopted [sessionauth.TagSize]byte
		copy(adopted[:], tag)
		session = &sessionState{
			peerID:    identity.PeerID,
			userID:    identity.UserID,
			deviceID:  identity.DeviceID,
			tag:       adopted,
			virtualIP: binding.virtualIP,
			createdAt: now,
			lastSeen:  now,
			expiresAt: now.Add(sessionauth.TTL(c.renew)),
		}
		c.sessions[identity.PeerID] = session
		return session, nil
	}
	if binding.userID != identity.UserID || binding.deviceID != identity.DeviceID ||
		session.userID != identity.UserID || session.deviceID != identity.DeviceID ||
		!bytesEqual16(session.tag, tag) {
		return nil, newError(protocol.OverlayError_CODE_SESSION_SUPERSEDED,
			"this peer id is active in another session")
	}
	session.lastSeen = now
	session.expiresAt = now.Add(sessionauth.TTL(c.renew))
	return session, nil
}

func bytesEqual16(tag [sessionauth.TagSize]byte, raw []byte) bool {
	return len(raw) == len(tag) && string(tag[:]) == string(raw)
}

// ExpireSessions removes expired session rows. Bindings stay in place so a
// client that reconnects with the same authenticated identity can re-join and
// receive the same VIP.
func (c *Controller) ExpireSessions(now time.Time) []peer.ID {
	c.mu.Lock()
	defer c.mu.Unlock()
	var expired []peer.ID
	for pid, session := range c.sessions {
		if now.Before(session.expiresAt) {
			continue
		}
		delete(c.sessions, pid)
		expired = append(expired, pid)
	}
	slices.Sort(expired)
	return expired
}

// SessionStatus reports whether an active overlay session belongs to the
// given user/device. It is the authoritative online signal for management APIs.
func (c *Controller) SessionStatus(userID, deviceID uint64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	for _, session := range c.sessions {
		if session.userID != userID || session.deviceID != deviceID {
			continue
		}
		if !now.Before(session.expiresAt) {
			continue
		}
		binding := c.clients[session.peerID]
		if binding != nil && binding.userID == userID && binding.deviceID == deviceID {
			return true
		}
	}
	return false
}
