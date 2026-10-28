package overlayapi

import (
	"net/netip"
	"slices"
	"sort"
	"time"

	"github.com/lanmusec/teleporter/center/internal/overlay"
	protocol "github.com/lanmusec/teleporter/proto"
	"github.com/lanmusec/teleporter/shared/sessionauth"
)

type sessionGrantValue struct {
	accessGrantID uint64
	networkUID    uint64
	dest          netip.Addr
	protocol      string
	ports         string
	mode          string
}

type sessionGrantKey struct {
	accessGrantID uint64
	networkUID    uint64
	dest          string
	protocol      string
	ports         string
	mode          string
}

// sessionAuthorizationsLocked signs one authorization per gateway in every
// network the binding belongs to. Callers must hold c.mu.
func (c *Controller) sessionAuthorizationsLocked(session *sessionState, binding *clientBinding, now time.Time) ([]*protocol.OverlaySessionAuthorization, *Error) {
	if c.signer == nil {
		return nil, newError(protocol.OverlayError_CODE_INTERNAL, "overlay signer is not configured")
	}
	expires := now.Add(sessionauth.TTL(c.renew))
	var out []*protocol.OverlaySessionAuthorization
	for _, network := range binding.networks {
		for _, gw := range c.networkGatewaysLocked(network) {
			auth := &protocol.OverlaySessionAuthorization{
				Version:        sessionauth.Version,
				SessionTag:     slices.Clone(session.tag[:]),
				UserId:         session.userID,
				DeviceId:       session.deviceID,
				PeerId:         []byte(session.peerID),
				GatewayPeerId:  []byte(gw.peerID),
				VirtualIp:      session.virtualIP.String(),
				PolicyRevision: c.revision,
				IssuedAt:       now.Unix(),
				ExpiresAt:      expires.Unix(),
				Grants:         c.sessionGrantsLocked(network, gw, session.userID),
			}
			if err := sessionauth.Sign(c.signer, auth); err != nil {
				return nil, newError(protocol.OverlayError_CODE_INTERNAL, "sign session authorization: %v", err)
			}
			out = append(out, auth)
		}
	}
	return out, nil
}

// sessionGrantsLocked builds the default gateway allows plus the current
// user's enabled access grants. Administrative access grants (even disabled)
// suppress the default allow for the same virtual destination.
func (c *Controller) sessionGrantsLocked(networkUID uint64, gw *gateway, userID uint64) []*protocol.OverlaySessionGrant {
	seen := make(map[sessionGrantKey]struct{})
	var values []sessionGrantValue
	add := func(accessGrantID uint64, dest netip.Addr, protocolName, ports, mode string) {
		key := sessionGrantKey{
			accessGrantID: accessGrantID,
			networkUID:    networkUID,
			dest:          netip.PrefixFrom(dest, 32).String(),
			protocol:      protocolName,
			ports:         ports,
			mode:          mode,
		}
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		values = append(values, sessionGrantValue{
			accessGrantID: accessGrantID,
			networkUID:    networkUID,
			dest:          dest,
			protocol:      protocolName,
			ports:         ports,
			mode:          mode,
		})
	}

	for _, real := range gw.allowedRealAddresses {
		realPrefix, virtualPrefix, ok := gatewayPrefixForAddr(gw, real)
		if !ok {
			continue
		}
		mapped, err := overlay.MapAddr(real, realPrefix, virtualPrefix)
		if err != nil {
			continue
		}
		if c.accessGrantGovernsLocked(networkUID, gw.peerID, mapped) {
			continue
		}
		add(0, mapped, "any", "any", sessionauth.ModeVirtual)
	}

	for _, grant := range c.accessGrants[networkUID] {
		if !grant.enabled || grant.gatewayPeer != gw.peerID || !slices.Contains(grant.allowedUsers, userID) {
			continue
		}
		virtual, ok := c.accessGrantVirtualAddrLocked(networkUID, grant.gatewayPeer, grant.realAddr)
		if !ok {
			continue
		}
		for _, permission := range grant.permissions {
			add(grant.id, virtual, permission.Protocol, permission.Ports, sessionauth.ModeVirtual)
			if c.accessGrantRealAllowedLocked(gw) {
				add(grant.id, grant.realAddr, permission.Protocol, permission.Ports, sessionauth.ModeReal)
			}
		}
	}

	sort.Slice(values, func(i, j int) bool {
		left, right := values[i], values[j]
		if left.dest != right.dest {
			return left.dest.Compare(right.dest) < 0
		}
		if left.protocol != right.protocol {
			return left.protocol < right.protocol
		}
		if left.ports != right.ports {
			return left.ports < right.ports
		}
		if left.accessGrantID != right.accessGrantID {
			return left.accessGrantID < right.accessGrantID
		}
		return left.mode < right.mode
	})
	out := make([]*protocol.OverlaySessionGrant, 0, len(values))
	for _, value := range values {
		out = append(out, &protocol.OverlaySessionGrant{
			AccessGrantId: value.accessGrantID,
			NetworkUid:    value.networkUID,
			DestPrefix:    netip.PrefixFrom(value.dest, 32).String(),
			Protocol:      value.protocol,
			Ports:         value.ports,
			Mode:          value.mode,
		})
	}
	return out
}
