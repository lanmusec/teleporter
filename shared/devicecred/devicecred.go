// Package devicecred issues and verifies PC device credentials.
//
// Credentials are signed by the center Ed25519 identity, bound to
// device_id/user_id/peer_id/network set, and short-lived. The device private
// key separately signs refresh/discover/overlay transcripts to prove the
// credential holder is the libp2p peer named in the credential.
package devicecred

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	"google.golang.org/protobuf/proto"

	protocol "github.com/lanmusec/teleporter/proto"
)

const (
	// DefaultTTL is the default device credential lifetime; clients renew with
	// the device key before expiry.
	DefaultTTL = time.Hour
	// DefaultClockSkew is the allowed clock skew between credential issuance
	// time and Auth timestamps.
	DefaultClockSkew = 2 * time.Minute
)

// Action is the business action in a device-signed transcript; it prevents
// cross-protocol replay.
type Action string

const (
	ActionRefresh  Action = "refresh"
	ActionDiscover Action = "discover"

	// Overlay control-stream actions are distinguished per method to prevent
	// replay between join/sync/heartbeat/audit.
	ActionOverlayJoin      Action = "overlay_join"
	ActionOverlaySync      Action = "overlay_sync"
	ActionOverlayHeartbeat Action = "overlay_heartbeat"
	ActionOverlayAudit     Action = "overlay_audit"
)

var (
	ErrMalformed    = errors.New("devicecred: malformed credential")
	ErrSignature    = errors.New("devicecred: invalid signature")
	ErrExpired      = errors.New("devicecred: credential expired")
	ErrNotYetValid  = errors.New("devicecred: credential issued in the future")
	ErrPeerMismatch = errors.New("devicecred: peer id mismatch")
	ErrStaleAuth    = errors.New("devicecred: auth timestamp outside allowed skew")
	ErrUnsupported  = errors.New("devicecred: unsupported key")
)

var (
	credentialDomain = []byte("teleporter/device-credential/v1\n")
	authDomain       = "teleporter/device-auth/v1\n"
)

// Claims are the logical fields signed by the center in a credential
// (excluding signature).
type Claims struct {
	DeviceID       uint64
	UserID         uint64
	PeerID         peer.ID
	Networks       []uint64
	PolicyRevision uint64
	IssuedAt       time.Time
	ExpiresAt      time.Time
}

// Issue signs a device credential with the center identity. networks is
// deduplicated and written in ascending order for deterministic encoding.
func Issue(signer crypto.PrivKey, deviceID, userID uint64, peerID peer.ID, networks []uint64, policyRevision uint64, now time.Time, ttl time.Duration) (*protocol.DeviceCredential, error) {
	if signer == nil || signer.Type() != crypto.Ed25519 {
		return nil, fmt.Errorf("%w: signer must be an Ed25519 key", ErrUnsupported)
	}
	if deviceID == 0 || userID == 0 {
		return nil, fmt.Errorf("%w: device_id and user_id are required", ErrMalformed)
	}
	if _, err := peer.IDFromBytes([]byte(peerID)); err != nil || peerID == "" {
		return nil, fmt.Errorf("%w: invalid peer id", ErrMalformed)
	}
	if ttl <= 0 {
		return nil, fmt.Errorf("%w: ttl must be positive", ErrMalformed)
	}
	cred := &protocol.DeviceCredential{
		DeviceId:       deviceID,
		UserId:         userID,
		PeerId:         []byte(peerID),
		Networks:       normalizeNetworks(networks),
		PolicyRevision: policyRevision,
		IssuedAt:       now.Unix(),
		ExpiresAt:      now.Add(ttl).Unix(),
	}
	data, err := unsignedBytes(cred)
	if err != nil {
		return nil, err
	}
	sig, err := signer.Sign(data)
	if err != nil {
		return nil, fmt.Errorf("devicecred: sign: %w", err)
	}
	cred.Signature = sig
	return cred, nil
}

// Decode parses a serialized device credential (without verifying the signature).
func Decode(b []byte) (*protocol.DeviceCredential, error) {
	if len(b) == 0 {
		return nil, fmt.Errorf("%w: empty encoding", ErrMalformed)
	}
	cred := &protocol.DeviceCredential{}
	if err := proto.Unmarshal(b, cred); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	return cred, nil
}

// Encode serializes a device credential for protocol frames or Electron persistence.
func Encode(cred *protocol.DeviceCredential) ([]byte, error) {
	if cred == nil {
		return nil, fmt.Errorf("%w: nil credential", ErrMalformed)
	}
	b, err := proto.Marshal(cred)
	if err != nil {
		return nil, fmt.Errorf("devicecred: encode: %w", err)
	}
	return b, nil
}

// ClaimsOf parses credential fields and validates their structure without
// verifying the signature.
func ClaimsOf(cred *protocol.DeviceCredential) (Claims, error) {
	if cred == nil {
		return Claims{}, fmt.Errorf("%w: nil credential", ErrMalformed)
	}
	if cred.DeviceId == 0 || cred.UserId == 0 {
		return Claims{}, fmt.Errorf("%w: missing device_id/user_id", ErrMalformed)
	}
	pid, err := peer.IDFromBytes(cred.PeerId)
	if err != nil || pid == "" {
		return Claims{}, fmt.Errorf("%w: invalid peer id", ErrMalformed)
	}
	if cred.ExpiresAt <= cred.IssuedAt {
		return Claims{}, fmt.Errorf("%w: expires_at must be after issued_at", ErrMalformed)
	}
	return Claims{
		DeviceID:       cred.DeviceId,
		UserID:         cred.UserId,
		PeerID:         pid,
		Networks:       slices.Clone(cred.Networks),
		PolicyRevision: cred.PolicyRevision,
		IssuedAt:       time.Unix(cred.IssuedAt, 0).UTC(),
		ExpiresAt:      time.Unix(cred.ExpiresAt, 0).UTC(),
	}, nil
}

// Verify checks the center signature, structure, validity period, and clock skew.
func Verify(centerPub crypto.PubKey, cred *protocol.DeviceCredential, now time.Time) error {
	_, err := verifySigned(centerPub, cred, now)
	return err
}

// VerifyForPeer extends Verify by requiring the credential peer_id to match
// the peer of the current libp2p connection.
func VerifyForPeer(centerPub crypto.PubKey, cred *protocol.DeviceCredential, expected peer.ID, now time.Time) error {
	claims, err := verifySigned(centerPub, cred, now)
	if err != nil {
		return err
	}
	if expected == "" || claims.PeerID != expected {
		return fmt.Errorf("%w: credential is bound to %s, connection is %s", ErrPeerMismatch, claims.PeerID, expected)
	}
	return nil
}

// SignAuth signs a business transcript with the device private key; the key
// must match the credential peer_id.
func SignAuth(priv crypto.PrivKey, cred *protocol.DeviceCredential, action Action, audience string, timestamp int64) ([]byte, error) {
	if priv == nil || cred == nil {
		return nil, fmt.Errorf("%w: nil key or credential", ErrMalformed)
	}
	if priv.Type() != crypto.Ed25519 {
		return nil, fmt.Errorf("%w: device key must be Ed25519", ErrUnsupported)
	}
	claims, err := ClaimsOf(cred)
	if err != nil {
		return nil, err
	}
	pid, err := peer.IDFromPrivateKey(priv)
	if err != nil || pid != claims.PeerID {
		return nil, ErrPeerMismatch
	}
	data, err := authTranscript(cred, action, audience, timestamp)
	if err != nil {
		return nil, err
	}
	sig, err := priv.Sign(data)
	if err != nil {
		return nil, fmt.Errorf("devicecred: sign auth: %w", err)
	}
	return sig, nil
}

// VerifyAuth verifies, in order, the center signature/validity, timestamp
// freshness, and the device private-key signature.
func VerifyAuth(centerPub crypto.PubKey, cred *protocol.DeviceCredential, action Action, audience string, timestamp int64, sig []byte, now time.Time) error {
	claims, err := verifySigned(centerPub, cred, now)
	if err != nil {
		return err
	}
	if len(sig) == 0 {
		return fmt.Errorf("%w: empty auth signature", ErrSignature)
	}
	if skew := now.Unix() - timestamp; skew > int64(DefaultClockSkew/time.Second) || skew < -int64(DefaultClockSkew/time.Second) {
		return fmt.Errorf("%w: timestamp %d, now %d", ErrStaleAuth, timestamp, now.Unix())
	}
	devicePub, err := claims.PeerID.ExtractPublicKey()
	if err != nil {
		return fmt.Errorf("%w: extract device key: %v", ErrUnsupported, err)
	}
	if devicePub.Type() != crypto.Ed25519 {
		return fmt.Errorf("%w: device key must be Ed25519", ErrUnsupported)
	}
	data, err := authTranscript(cred, action, audience, timestamp)
	if err != nil {
		return err
	}
	ok, err := devicePub.Verify(data, sig)
	if err != nil || !ok {
		return fmt.Errorf("%w: auth proof rejected", ErrSignature)
	}
	return nil
}

func verifySigned(centerPub crypto.PubKey, cred *protocol.DeviceCredential, now time.Time) (Claims, error) {
	if centerPub == nil {
		return Claims{}, fmt.Errorf("%w: missing center public key", ErrMalformed)
	}
	if cred == nil || len(cred.Signature) == 0 {
		return Claims{}, fmt.Errorf("%w: missing signature", ErrSignature)
	}
	data, err := unsignedBytes(cred)
	if err != nil {
		return Claims{}, err
	}
	ok, err := centerPub.Verify(data, cred.Signature)
	if err != nil || !ok {
		return Claims{}, fmt.Errorf("%w: center signature rejected", ErrSignature)
	}
	claims, err := ClaimsOf(cred)
	if err != nil {
		return Claims{}, err
	}
	if now.Unix() >= cred.ExpiresAt {
		return Claims{}, fmt.Errorf("%w: expired at %s", ErrExpired, claims.ExpiresAt.Format(time.RFC3339))
	}
	if cred.IssuedAt > now.Add(DefaultClockSkew).Unix() {
		return Claims{}, fmt.Errorf("%w: issued at %s", ErrNotYetValid, claims.IssuedAt.Format(time.RFC3339))
	}
	return claims, nil
}

func unsignedBytes(cred *protocol.DeviceCredential) ([]byte, error) {
	if cred == nil {
		return nil, fmt.Errorf("%w: nil credential", ErrMalformed)
	}
	clone, ok := proto.Clone(cred).(*protocol.DeviceCredential)
	if !ok {
		return nil, fmt.Errorf("%w: clone failed", ErrMalformed)
	}
	clone.Signature = nil
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(clone)
	if err != nil {
		return nil, fmt.Errorf("devicecred: marshal: %w", err)
	}
	out := make([]byte, 0, len(credentialDomain)+len(body))
	out = append(out, credentialDomain...)
	out = append(out, body...)
	return out, nil
}

func authTranscript(cred *protocol.DeviceCredential, action Action, audience string, timestamp int64) ([]byte, error) {
	if cred == nil {
		return nil, fmt.Errorf("%w: nil credential", ErrMalformed)
	}
	if action == "" || strings.ContainsAny(string(action), "\r\n") {
		return nil, fmt.Errorf("%w: invalid action", ErrMalformed)
	}
	if audience == "" || strings.ContainsAny(audience, "\r\n") {
		return nil, fmt.Errorf("%w: invalid audience", ErrMalformed)
	}
	unsigned, err := unsignedBytes(cred)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(unsigned)
	return []byte(fmt.Sprintf("%s%s\n%s\n%d\n%x", authDomain, action, audience, timestamp, sum)), nil
}

func normalizeNetworks(networks []uint64) []uint64 {
	out := slices.Clone(networks)
	slices.Sort(out)
	return slices.Compact(out)
}
