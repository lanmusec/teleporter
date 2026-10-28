// Package sessionauth signs and verifies short-lived, per-gateway overlay
// session authorizations and matches IPv4 packets against their grants.
package sessionauth

import (
	"crypto/rand"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	libp2pcrypto "github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	"google.golang.org/protobuf/proto"

	protocol "github.com/lanmusec/teleporter/proto"
	"github.com/lanmusec/teleporter/shared/overlayacl"
)

const (
	Version     uint32 = 1
	TagSize            = 16
	MaxAuthBody        = 1 << 20

	ModeVirtual = "virtual"
	ModeReal    = "real"
)

var DefaultClockSkew = time.Minute

var (
	ErrMalformed       = errors.New("sessionauth: malformed authorization")
	ErrSignature       = errors.New("sessionauth: invalid signature")
	ErrExpired         = errors.New("sessionauth: authorization expired")
	ErrNotYetValid     = errors.New("sessionauth: authorization issued in the future")
	ErrPeerMismatch    = errors.New("sessionauth: peer id mismatch")
	ErrGatewayMismatch = errors.New("sessionauth: gateway id mismatch")
	ErrUnsupportedKey  = errors.New("sessionauth: unsupported key")
)

var domain = []byte("teleporter.session-auth.v1\n")

// PortRange is an inclusive destination TCP/UDP port range. First==Last is a
// single port.
type PortRange struct {
	First uint16
	Last  uint16
}

// Grant is the validated, allocation-free form used by the gateway packet path.
type Grant struct {
	AccessGrantID uint64
	NetworkUID    uint64
	Dest          netip.Prefix
	Protocol      overlayacl.Protocol
	Ports         []PortRange
	Mode          string
}

// Verified is a structurally valid, correctly signed authorization.
type Verified struct {
	UserID         uint64
	DeviceID       uint64
	PeerID         peer.ID
	Gateway        peer.ID
	VirtualIP      netip.Addr
	PolicyRevision uint64
	Tag            [TagSize]byte
	IssuedAt       time.Time
	ExpiresAt      time.Time
	Grants         []Grant
}

// NewTag returns a cryptographically random 16-byte session tag.
func NewTag() ([TagSize]byte, error) {
	var tag [TagSize]byte
	if _, err := rand.Read(tag[:]); err != nil {
		return [TagSize]byte{}, fmt.Errorf("sessionauth: read session tag: %w", err)
	}
	return tag, nil
}

// TTL derives the authorization lifetime from the center renewal interval.
func TTL(renew time.Duration) time.Duration {
	ttl := 3 * renew
	if ttl < time.Minute {
		ttl = time.Minute
	}
	if ttl > 5*time.Minute {
		ttl = 5 * time.Minute
	}
	return ttl
}

// Sign validates the authorization fields and writes an Ed25519 signature over
// the domain-separated deterministic protobuf encoding.
func Sign(priv libp2pcrypto.PrivKey, auth *protocol.OverlaySessionAuthorization) error {
	if priv == nil || priv.Type() != libp2pcrypto.Ed25519 {
		return fmt.Errorf("%w: signer must be Ed25519", ErrUnsupportedKey)
	}
	if _, err := validateFields(auth); err != nil {
		return err
	}
	clone, ok := proto.Clone(auth).(*protocol.OverlaySessionAuthorization)
	if !ok {
		return fmt.Errorf("%w: clone failed", ErrMalformed)
	}
	clone.Signature = nil
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(clone)
	if err != nil {
		return fmt.Errorf("sessionauth: marshal: %w", err)
	}
	data := make([]byte, 0, len(domain)+len(body))
	data = append(data, domain...)
	data = append(data, body...)
	sig, err := priv.Sign(data)
	if err != nil {
		return fmt.Errorf("sessionauth: sign: %w", err)
	}
	auth.Signature = sig
	return nil
}

// Verify validates the structure, time window, audience, grants and signature.
func Verify(pub libp2pcrypto.PubKey, auth *protocol.OverlaySessionAuthorization, now time.Time, expectedPeer, expectedGateway peer.ID) (*Verified, error) {
	if pub == nil || pub.Type() != libp2pcrypto.Ed25519 {
		return nil, fmt.Errorf("%w: verifier must be Ed25519", ErrUnsupportedKey)
	}
	verified, err := validateFields(auth)
	if err != nil {
		return nil, err
	}
	if len(auth.GetSignature()) == 0 {
		return nil, fmt.Errorf("%w: missing signature", ErrSignature)
	}
	if verified.PeerID != expectedPeer {
		return nil, fmt.Errorf("%w: authorization peer %s, stream peer %s", ErrPeerMismatch, verified.PeerID, expectedPeer)
	}
	if verified.Gateway != expectedGateway {
		return nil, fmt.Errorf("%w: authorization gateway %s, local gateway %s", ErrGatewayMismatch, verified.Gateway, expectedGateway)
	}
	clone, ok := proto.Clone(auth).(*protocol.OverlaySessionAuthorization)
	if !ok {
		return nil, fmt.Errorf("%w: clone failed", ErrMalformed)
	}
	clone.Signature = nil
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(clone)
	if err != nil {
		return nil, fmt.Errorf("%w: marshal: %v", ErrMalformed, err)
	}
	data := make([]byte, 0, len(domain)+len(body))
	data = append(data, domain...)
	data = append(data, body...)
	ok, err = pub.Verify(data, auth.GetSignature())
	if err != nil || !ok {
		return nil, ErrSignature
	}
	if now.Unix() >= verified.ExpiresAt.Unix() {
		return nil, fmt.Errorf("%w: expired at %s", ErrExpired, verified.ExpiresAt.Format(time.RFC3339))
	}
	if now.Add(DefaultClockSkew).Unix() < verified.IssuedAt.Unix() {
		return nil, fmt.Errorf("%w: issued at %s", ErrNotYetValid, verified.IssuedAt.Format(time.RFC3339))
	}
	return verified, nil
}

// Decode parses a protobuf authorization body and enforces the 1 MiB cap.
func Decode(body []byte) (*protocol.OverlaySessionAuthorization, error) {
	if len(body) == 0 || len(body) > MaxAuthBody {
		return nil, fmt.Errorf("%w: body length %d", ErrMalformed, len(body))
	}
	auth := &protocol.OverlaySessionAuthorization{}
	if err := proto.Unmarshal(body, auth); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	return auth, nil
}

// Encode serializes an authorization and enforces the 1 MiB cap.
func Encode(auth *protocol.OverlaySessionAuthorization) ([]byte, error) {
	if auth == nil {
		return nil, fmt.Errorf("%w: nil authorization", ErrMalformed)
	}
	body, err := proto.Marshal(auth)
	if err != nil {
		return nil, fmt.Errorf("sessionauth: marshal: %w", err)
	}
	if len(body) > MaxAuthBody {
		return nil, fmt.Errorf("%w: body length %d > %d", ErrMalformed, len(body), MaxAuthBody)
	}
	return body, nil
}

// Allows reports whether one IPv4 packet is within the signed grants. It is a
// pure numeric match: the caller has already validated and parsed the packet.
func (v *Verified) Allows(dst netip.Addr, ipProtocol byte, dstPort uint16) (uint64, string, bool) {
	if v == nil {
		return 0, "", false
	}
	for _, grant := range v.Grants {
		if !grant.Dest.Contains(dst) {
			continue
		}
		switch grant.Protocol {
		case overlayacl.ProtocolAny:
		case overlayacl.ProtocolTCP:
			if ipProtocol != 6 || !portAllowed(grant.Ports, dstPort) {
				continue
			}
		case overlayacl.ProtocolUDP:
			if ipProtocol != 17 || !portAllowed(grant.Ports, dstPort) {
				continue
			}
		case overlayacl.ProtocolICMP:
			if ipProtocol != 1 {
				continue
			}
		default:
			continue
		}
		return grant.AccessGrantID, grant.Mode, true
	}
	return 0, "", false
}

func portAllowed(ranges []PortRange, port uint16) bool {
	if len(ranges) == 0 {
		return true
	}
	for _, r := range ranges {
		if port >= r.First && port <= r.Last {
			return true
		}
	}
	return false
}

func validateFields(auth *protocol.OverlaySessionAuthorization) (*Verified, error) {
	if auth == nil {
		return nil, fmt.Errorf("%w: nil authorization", ErrMalformed)
	}
	if auth.GetVersion() != Version {
		return nil, fmt.Errorf("%w: version %d", ErrMalformed, auth.GetVersion())
	}
	if len(auth.GetSessionTag()) != TagSize {
		return nil, fmt.Errorf("%w: session_tag length %d", ErrMalformed, len(auth.GetSessionTag()))
	}
	if auth.GetUserId() == 0 || auth.GetDeviceId() == 0 {
		return nil, fmt.Errorf("%w: user_id/device_id are required", ErrMalformed)
	}
	peerID, err := peer.IDFromBytes(auth.GetPeerId())
	if err != nil || peerID == "" {
		return nil, fmt.Errorf("%w: invalid peer_id", ErrMalformed)
	}
	gatewayID, err := peer.IDFromBytes(auth.GetGatewayPeerId())
	if err != nil || gatewayID == "" {
		return nil, fmt.Errorf("%w: invalid gateway_peer_id", ErrMalformed)
	}
	vip, err := netip.ParseAddr(strings.TrimSpace(auth.GetVirtualIp()))
	if err != nil || !vip.Is4() {
		return nil, fmt.Errorf("%w: virtual_ip %q", ErrMalformed, auth.GetVirtualIp())
	}
	if auth.GetIssuedAt() <= 0 || auth.GetExpiresAt() <= auth.GetIssuedAt() {
		return nil, fmt.Errorf("%w: invalid issued_at/expires_at", ErrMalformed)
	}
	tag := [TagSize]byte{}
	copy(tag[:], auth.GetSessionTag())
	verified := &Verified{
		UserID:         auth.GetUserId(),
		DeviceID:       auth.GetDeviceId(),
		PeerID:         peerID,
		Gateway:        gatewayID,
		VirtualIP:      vip.Unmap(),
		PolicyRevision: auth.GetPolicyRevision(),
		Tag:            tag,
		IssuedAt:       time.Unix(auth.GetIssuedAt(), 0).UTC(),
		ExpiresAt:      time.Unix(auth.GetExpiresAt(), 0).UTC(),
	}
	for i, raw := range auth.GetGrants() {
		if raw == nil {
			return nil, fmt.Errorf("%w: grant %d is nil", ErrMalformed, i+1)
		}
		dest, err := netip.ParsePrefix(strings.TrimSpace(raw.GetDestPrefix()))
		if err != nil || !dest.Addr().Is4() || dest.Bits() != 32 {
			return nil, fmt.Errorf("%w: grant %d dest_prefix %q", ErrMalformed, i+1, raw.GetDestPrefix())
		}
		protocolName, err := overlayacl.ParseProtocol(raw.GetProtocol())
		if err != nil {
			return nil, fmt.Errorf("%w: grant %d: %v", ErrMalformed, i+1, err)
		}
		tokens, err := overlayacl.ParsePorts(protocolName, raw.GetPorts())
		if err != nil {
			return nil, fmt.Errorf("%w: grant %d: %v", ErrMalformed, i+1, err)
		}
		ports, err := parsePortRanges(tokens)
		if err != nil {
			return nil, fmt.Errorf("%w: grant %d: %v", ErrMalformed, i+1, err)
		}
		mode := strings.TrimSpace(raw.GetMode())
		if mode != ModeVirtual && mode != ModeReal {
			return nil, fmt.Errorf("%w: grant %d mode %q", ErrMalformed, i+1, raw.GetMode())
		}
		verified.Grants = append(verified.Grants, Grant{
			AccessGrantID: raw.GetAccessGrantId(),
			NetworkUID:    raw.GetNetworkUid(),
			Dest:          dest.Masked(),
			Protocol:      protocolName,
			Ports:         ports,
			Mode:          mode,
		})
	}
	return verified, nil
}

func parsePortRanges(tokens []string) ([]PortRange, error) {
	if len(tokens) == 0 {
		return nil, nil
	}
	out := make([]PortRange, 0, len(tokens))
	for _, token := range tokens {
		token = strings.TrimSpace(token)
		var first, last uint16
		if strings.Contains(token, "-") {
			if _, err := fmt.Sscanf(token, "%d-%d", &first, &last); err != nil || first == 0 || last < first {
				return nil, fmt.Errorf("invalid port range %q", token)
			}
		} else {
			var port uint16
			if _, err := fmt.Sscanf(token, "%d", &port); err != nil || port == 0 {
				return nil, fmt.Errorf("invalid port %q", token)
			}
			first, last = port, port
		}
		out = append(out, PortRange{First: first, Last: last})
	}
	return out, nil
}
