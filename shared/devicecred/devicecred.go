// Package devicecred 签发和验证 PC 设备凭据。
//
// 凭据由中心 Ed25519 身份签名，绑定 device_id/user_id/peer_id/网络集合，
// 短期有效。设备私钥另行对 refresh/discover/proxy 转录签名，证明凭据持有者
// 就是凭据中的 libp2p peer。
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
	// DefaultTTL 是设备凭据默认有效期；客户端在到期前用设备密钥续签。
	DefaultTTL = time.Hour
	// DefaultClockSkew 是凭据签发时间与 Auth 时间戳允许的时钟偏差。
	DefaultClockSkew = 2 * time.Minute
)

// Action 是设备签名转录的业务动作，避免跨协议重放。
type Action string

const (
	ActionRefresh  Action = "refresh"
	ActionDiscover Action = "discover"
	ActionProxy    Action = "proxy"

	// Overlay 控制流的动作按方法区分，避免 join/sync/heartbeat/audit
	// 之间重放。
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

// Claims 是凭据中由中心签名的逻辑字段（不含 signature）。
type Claims struct {
	DeviceID       uint64
	UserID         uint64
	PeerID         peer.ID
	Networks       []uint64
	PolicyRevision uint64
	IssuedAt       time.Time
	ExpiresAt      time.Time
}

// Issue 由中心身份签发设备凭据。networks 会去重并按升序写入，保证编码确定。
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

// Decode 解析序列化的设备凭据（不验证签名）。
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

// Encode 序列化设备凭据，供协议帧携带或 Electron 持久化。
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

// ClaimsOf 解析凭据字段并做结构校验，不验证签名。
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

// Verify 验证中心签名、结构、有效期与时钟偏差。
func Verify(centerPub crypto.PubKey, cred *protocol.DeviceCredential, now time.Time) error {
	_, err := verifySigned(centerPub, cred, now)
	return err
}

// VerifyForPeer 在 Verify 基础上要求凭据 peer_id 与当前 libp2p 连接对端一致。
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

// SignAuth 用设备私钥对业务转录签名；私钥必须对应凭据中的 peer_id。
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

// VerifyAuth 依次验证中心签名/有效期、时间戳新鲜度和设备私钥签名。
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
