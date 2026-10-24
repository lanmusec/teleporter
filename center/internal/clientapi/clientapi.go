// Package clientapi 实现 PC 客户端的 libp2p 注册/续签协议：
// Enroll（账号密码首次绑定设备）、Refresh/Discover（设备凭据 + 私钥签名）。
package clientapi

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	libp2pprotocol "github.com/libp2p/go-libp2p/core/protocol"
	"golang.org/x/crypto/bcrypt"

	"github.com/lanmusec/teleporter/center/internal/sharedstate"
	"github.com/lanmusec/teleporter/center/internal/store"
	"github.com/lanmusec/teleporter/proto"
	"github.com/lanmusec/teleporter/shared/devicecred"
)

// dummyPasswordHash 用于未知账号时仍执行一次 bcrypt，收敛时间侧信道。
const dummyPasswordHash = "$2a$10$7EqJtq98hPqEX7fNZaFWoOhi5B0G1s5Q1j5o5W5n5J5T5Y5Z5Y5Z"

const (
	defaultRenewInterval = 20 * time.Minute
	enrollRateLimit      = 10
	enrollRateWindow     = time.Minute
	maxDeviceNameLen     = 128
	maxPlatformLen       = 32
)

type Options struct {
	Host       host.Host
	Store      store.Store
	Limiter    sharedstate.Limiter
	Log        *slog.Logger
	CredTTL    time.Duration
	RenewEvery time.Duration
}

type Server struct {
	host       host.Host
	store      store.Store
	limiter    sharedstate.Limiter
	log        *slog.Logger
	signer     crypto.PrivKey
	centerPub  crypto.PubKey
	centerPubB []byte
	credTTL    time.Duration
	renewEvery time.Duration
}

func New(opts Options) (*Server, error) {
	if opts.Host == nil || opts.Store == nil || opts.Limiter == nil || opts.Log == nil {
		return nil, errors.New("clientapi: host, store, limiter and logger are required")
	}
	priv := opts.Host.Peerstore().PrivKey(opts.Host.ID())
	if priv == nil {
		return nil, errors.New("clientapi: center identity private key is required")
	}
	pub, err := opts.Host.ID().ExtractPublicKey()
	if err != nil {
		return nil, fmt.Errorf("clientapi: center identity must embed its public key: %w", err)
	}
	pubB, err := crypto.MarshalPublicKey(pub)
	if err != nil {
		return nil, fmt.Errorf("clientapi: marshal center public key: %w", err)
	}
	ttl := opts.CredTTL
	if ttl <= 0 {
		ttl = devicecred.DefaultTTL
	}
	renew := opts.RenewEvery
	if renew <= 0 {
		renew = defaultRenewInterval
	}
	return &Server{
		host:       opts.Host,
		store:      opts.Store,
		limiter:    opts.Limiter,
		log:        opts.Log,
		signer:     priv,
		centerPub:  pub,
		centerPubB: pubB,
		credTTL:    ttl,
		renewEvery: renew,
	}, nil
}

func (s *Server) Start() {
	s.host.SetStreamHandler(libp2pprotocol.ID(protocol.ClientID), s.handleStream)
}

func (s *Server) handleStream(stream network.Stream) {
	defer stream.Close()
	remote := stream.Conn().RemotePeer()

	var req protocol.ClientRequest
	if err := protocol.ReadMsg(stream, &req); err != nil {
		s.log.Warn("read client request", "peer", remote.String(), "err", err)
		stream.Reset()
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	resp := s.dispatch(ctx, remote, &req)
	if err := protocol.WriteMsg(stream, resp); err != nil {
		s.log.Warn("write client response", "peer", remote.String(), "err", err)
		stream.Reset()
	}
}

func (s *Server) dispatch(ctx context.Context, remote peer.ID, req *protocol.ClientRequest) *protocol.ClientResponse {
	switch k := req.Kind.(type) {
	case *protocol.ClientRequest_Enroll:
		return s.handleEnroll(ctx, remote, k.Enroll)
	case *protocol.ClientRequest_Refresh:
		return s.handleRefresh(ctx, remote, k.Refresh)
	case *protocol.ClientRequest_Discover:
		return s.handleDiscover(ctx, remote, k.Discover)
	default:
		return errResp(protocol.ClientError_CODE_INVALID_REQUEST, "unknown request kind")
	}
}

func (s *Server) handleEnroll(ctx context.Context, remote peer.ID, req *protocol.EnrollRequest) *protocol.ClientResponse {
	if req == nil {
		return errResp(protocol.ClientError_CODE_INVALID_REQUEST, "missing enroll request")
	}
	if req.Username == "" || req.Password == "" || req.DeviceName == "" {
		return errResp(protocol.ClientError_CODE_INVALID_REQUEST, "username, password and device_name are required")
	}
	if len(req.DeviceName) > maxDeviceNameLen || len(req.Platform) > maxPlatformLen {
		return errResp(protocol.ClientError_CODE_INVALID_REQUEST, "device_name/platform too long")
	}
	if peer.ID(req.PeerId) != remote {
		return errResp(protocol.ClientError_CODE_INVALID_REQUEST, "peer_id must match the connection identity")
	}
	devicePub, err := crypto.UnmarshalPublicKey(req.DevicePublicKey)
	if err != nil {
		return errResp(protocol.ClientError_CODE_INVALID_REQUEST, "invalid device_public_key")
	}
	derived, err := peer.IDFromPublicKey(devicePub)
	if err != nil || derived != remote {
		return errResp(protocol.ClientError_CODE_INVALID_REQUEST, "device_public_key does not match peer_id")
	}
	if devicePub.Type() != crypto.Ed25519 {
		return errResp(protocol.ClientError_CODE_INVALID_REQUEST, "device key must be Ed25519")
	}

	if ok, err := s.limiter.Allow(ctx, "client-enroll:"+remote.String(), enrollRateLimit, enrollRateWindow); err != nil {
		s.log.Error("client enroll rate limiter", "err", err)
		return errResp(protocol.ClientError_CODE_INTERNAL, "store failure")
	} else if !ok {
		return errResp(protocol.ClientError_CODE_RATE_LIMITED, "too many enrollment attempts; retry later")
	}

	now := time.Now()
	user, lookupErr := s.store.GetUserByUsername(ctx, req.Username)
	if lookupErr != nil {
		_ = bcrypt.CompareHashAndPassword([]byte(dummyPasswordHash), []byte(req.Password))
		s.recordFailure(ctx, "ip:"+remote.String(), 0)
		return errResp(protocol.ClientError_CODE_INVALID_CREDENTIALS, "invalid username or password")
	}
	locked, err := s.limiter.UserLocked(ctx, user.ID)
	if err != nil {
		s.log.Error("client enroll lock check", "err", err)
		return errResp(protocol.ClientError_CODE_INTERNAL, "store failure")
	}
	if locked {
		return errResp(protocol.ClientError_CODE_ACCOUNT_LOCKED, "too many failed attempts; retry later")
	}
	if user.PasswordHash == "" || bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(req.Password)) != nil {
		s.recordFailure(ctx, "ip:"+remote.String(), user.ID)
		return errResp(protocol.ClientError_CODE_INVALID_CREDENTIALS, "invalid username or password")
	}
	if user.Disabled {
		return errResp(protocol.ClientError_CODE_UNAUTHORIZED, "account is disabled")
	}
	if user.MustChangePassword {
		return errResp(protocol.ClientError_CODE_PASSWORD_CHANGE_REQUIRED, "password change required in the web console")
	}

	device, err := s.store.CreateClientDevice(ctx, store.ClientDevice{
		UserID:   user.ID,
		PeerID:   remote.String(),
		Name:     req.DeviceName,
		Platform: req.Platform,
	})
	switch {
	case err == nil:
	case errors.Is(err, store.ErrDeviceRevoked):
		return errResp(protocol.ClientError_CODE_DEVICE_REVOKED, "device has been revoked")
	case errors.Is(err, store.ErrExists):
		return errResp(protocol.ClientError_CODE_DEVICE_CONFLICT, "device is bound to another user")
	case errors.Is(err, store.ErrNotFound):
		return errResp(protocol.ClientError_CODE_INTERNAL, "store failure")
	default:
		s.log.Error("create client device", "peer", remote.String(), "err", err)
		return errResp(protocol.ClientError_CODE_INTERNAL, "store failure")
	}

	_ = s.limiter.ResetFailures(ctx, "ip:"+remote.String(), userFailureKey(user.ID))
	_ = s.store.TouchUserLogin(ctx, user.ID, now)

	nets, gateways, networkUIDs, policyRev, err := s.directory(ctx, user.ID)
	if err != nil {
		s.log.Error("build client directory", "user_id", user.ID, "err", err)
		return errResp(protocol.ClientError_CODE_INTERNAL, "store failure")
	}
	cred, err := devicecred.Issue(s.signer, device.ID, user.ID, remote, networkUIDs, policyRev, now, s.credTTL)
	if err != nil {
		s.log.Error("issue device credential", "peer", remote.String(), "err", err)
		return errResp(protocol.ClientError_CODE_INTERNAL, "store failure")
	}
	s.audit(ctx, user, "device.enroll", fmt.Sprintf("device:%d", device.ID), remote,
		map[string]any{"device_name": device.Name, "platform": device.Platform, "networks": networkUIDs})
	s.log.Info("client enrolled",
		"peer", remote.String(), "user", user.Username, "device_id", device.ID, "networks", len(networkUIDs))

	return &protocol.ClientResponse{Kind: &protocol.ClientResponse_Enroll{Enroll: &protocol.EnrollResponse{
		Credential:       cred,
		Networks:         nets,
		Gateways:         gateways,
		CenterPublicKey:  s.centerPubB,
		RenewIntervalSec: uint32(s.renewEvery / time.Second),
	}}}
}

func (s *Server) handleRefresh(ctx context.Context, remote peer.ID, req *protocol.RefreshRequest) *protocol.ClientResponse {
	user, cred, device, resp := s.authenticate(ctx, remote, req.GetAuth(), devicecred.ActionRefresh)
	if resp != nil {
		return resp
	}
	now := time.Now()

	nets, gateways, networkUIDs, policyRev, err := s.directory(ctx, user.ID)
	if err != nil {
		s.log.Error("build client directory", "user_id", user.ID, "err", err)
		return errResp(protocol.ClientError_CODE_INTERNAL, "store failure")
	}
	next, err := devicecred.Issue(s.signer, device.ID, user.ID, remote, networkUIDs, policyRev, now, s.credTTL)
	if err != nil {
		s.log.Error("refresh device credential", "peer", remote.String(), "err", err)
		return errResp(protocol.ClientError_CODE_INTERNAL, "store failure")
	}
	_ = s.store.TouchClientDevice(ctx, device.ID, now)
	s.audit(ctx, user, "device.refresh", fmt.Sprintf("device:%d", device.ID), remote,
		map[string]any{"networks": networkUIDs, "previous_expires_at": cred.ExpiresAt})
	s.log.Debug("client credential refreshed",
		"peer", remote.String(), "user", user.Username, "device_id", device.ID, "networks", len(networkUIDs))

	return &protocol.ClientResponse{Kind: &protocol.ClientResponse_Refresh{Refresh: &protocol.RefreshResponse{
		Credential:       next,
		Networks:         nets,
		Gateways:         gateways,
		RenewIntervalSec: uint32(s.renewEvery / time.Second),
	}}}
}

func (s *Server) handleDiscover(ctx context.Context, remote peer.ID, req *protocol.DiscoverRequest) *protocol.ClientResponse {
	user, _, device, resp := s.authenticate(ctx, remote, req.GetAuth(), devicecred.ActionDiscover)
	if resp != nil {
		return resp
	}
	nets, gateways, _, _, err := s.directory(ctx, user.ID)
	if err != nil {
		s.log.Error("build client directory", "user_id", user.ID, "err", err)
		return errResp(protocol.ClientError_CODE_INTERNAL, "store failure")
	}
	_ = s.store.TouchClientDevice(ctx, device.ID, time.Now())
	return &protocol.ClientResponse{Kind: &protocol.ClientResponse_Discover{Discover: &protocol.DiscoverResponse{
		Networks: nets,
		Gateways: gateways,
	}}}
}

// authenticate 校验凭据、设备状态、用户状态与设备签名；失败时返回响应。
func (s *Server) authenticate(ctx context.Context, remote peer.ID, auth *protocol.DeviceAuth, action devicecred.Action) (store.User, *protocol.DeviceCredential, store.ClientDevice, *protocol.ClientResponse) {
	fail := func(code protocol.ClientError_Code, msg string) (store.User, *protocol.DeviceCredential, store.ClientDevice, *protocol.ClientResponse) {
		return store.User{}, nil, store.ClientDevice{}, errResp(code, msg)
	}
	if auth == nil || len(auth.Credential) == 0 || len(auth.Signature) == 0 || auth.Timestamp == 0 {
		return fail(protocol.ClientError_CODE_UNAUTHORIZED, "missing device authentication")
	}
	cred, err := devicecred.Decode(auth.Credential)
	if err != nil {
		return fail(protocol.ClientError_CODE_UNAUTHORIZED, "invalid device credential")
	}
	now := time.Now()
	if err := devicecred.VerifyForPeer(s.centerPub, cred, remote, now); err != nil {
		switch {
		case errors.Is(err, devicecred.ErrExpired):
			return fail(protocol.ClientError_CODE_CREDENTIAL_EXPIRED, "credential expired; re-enroll required")
		case errors.Is(err, devicecred.ErrPeerMismatch):
			return fail(protocol.ClientError_CODE_UNAUTHORIZED, "credential peer mismatch")
		default:
			return fail(protocol.ClientError_CODE_UNAUTHORIZED, "invalid device credential")
		}
	}
	if err := devicecred.VerifyAuth(s.centerPub, cred, action, s.host.ID().String(), auth.Timestamp, auth.Signature, now); err != nil {
		switch {
		case errors.Is(err, devicecred.ErrStaleAuth):
			return fail(protocol.ClientError_CODE_UNAUTHORIZED, "stale device authentication")
		case errors.Is(err, devicecred.ErrExpired):
			return fail(protocol.ClientError_CODE_CREDENTIAL_EXPIRED, "credential expired; re-enroll required")
		default:
			return fail(protocol.ClientError_CODE_UNAUTHORIZED, "invalid device signature")
		}
	}

	device, err := s.store.GetClientDeviceByPeer(ctx, remote.String())
	if errors.Is(err, store.ErrNotFound) {
		return fail(protocol.ClientError_CODE_UNAUTHORIZED, "device is not enrolled")
	}
	if err != nil {
		s.log.Error("load client device", "peer", remote.String(), "err", err)
		return fail(protocol.ClientError_CODE_INTERNAL, "store failure")
	}
	if device.Status == store.ClientDeviceRevoked {
		return fail(protocol.ClientError_CODE_DEVICE_REVOKED, "device has been revoked")
	}
	if device.ID != cred.DeviceId || device.UserID != cred.UserId {
		return fail(protocol.ClientError_CODE_UNAUTHORIZED, "credential does not match device")
	}
	user, err := s.store.GetUserByID(ctx, device.UserID)
	if errors.Is(err, store.ErrNotFound) {
		return fail(protocol.ClientError_CODE_UNAUTHORIZED, "user no longer exists")
	}
	if err != nil {
		s.log.Error("load client user", "user_id", device.UserID, "err", err)
		return fail(protocol.ClientError_CODE_INTERNAL, "store failure")
	}
	if user.Disabled {
		return fail(protocol.ClientError_CODE_UNAUTHORIZED, "account is disabled")
	}
	return user, cred, device, nil
}

func (s *Server) directory(ctx context.Context, userID uint64) ([]*protocol.NetworkInfo, []*protocol.GatewayInfo, []uint64, uint64, error) {
	nets, err := s.store.ListNetworksForUser(ctx, userID)
	if err != nil {
		return nil, nil, nil, 0, fmt.Errorf("list networks: %w", err)
	}
	nodes, err := s.store.ListNodes(ctx)
	if err != nil {
		return nil, nil, nil, 0, fmt.Errorf("list nodes: %w", err)
	}
	policyRev, err := s.store.Revision(ctx)
	if err != nil {
		return nil, nil, nil, 0, fmt.Errorf("read revision: %w", err)
	}
	visible := make(map[uint64]bool, len(nets))
	infos := make([]*protocol.NetworkInfo, 0, len(nets))
	uids := make([]uint64, 0, len(nets))
	for _, n := range nets {
		visible[n.UID] = true
		uids = append(uids, n.UID)
		infos = append(infos, &protocol.NetworkInfo{
			Uid:            n.UID,
			Id:             n.ID,
			Name:           n.Name,
			PolicyRevision: policyRev,
		})
	}
	var gateways []*protocol.GatewayInfo
	for _, n := range nodes {
		if !visible[n.NetworkUID] || !n.ProxyEnabled {
			continue
		}
		pid, err := peer.Decode(n.PeerID)
		if err != nil {
			continue
		}
		gateways = append(gateways, &protocol.GatewayInfo{
			NetworkUid:   n.NetworkUID,
			PeerId:       []byte(pid),
			Addrs:        n.Addrs,
			RelayAddrs:   n.RelayAddrs,
			EgressCidrs:  n.EgressCIDRs,
			Version:      n.Version,
			ProxyEnabled: n.ProxyEnabled,
		})
	}
	return infos, gateways, uids, policyRev, nil
}

func (s *Server) recordFailure(ctx context.Context, ipKey string, userID uint64) {
	keys := []string{userFailureKey(userID)}
	if userID == 0 {
		keys = []string{ipKey}
	} else {
		keys = append(keys, ipKey)
	}
	for _, key := range keys {
		if err := s.limiter.RecordFailure(ctx, key); err != nil {
			s.log.Error("record client auth failure", "err", err)
		}
	}
}

func userFailureKey(userID uint64) string {
	return fmt.Sprintf("user:%d", userID)
}

func (s *Server) audit(ctx context.Context, user store.User, action, target string, remote peer.ID, detail map[string]any) {
	ev := store.AuditEvent{
		At:          time.Now(),
		ActorUserID: user.ID,
		Actor:       user.Username,
		Roles:       []string{user.Role},
		Method:      "libp2p",
		Action:      action,
		Target:      target,
		Detail:      detail,
		IP:          remote.String(),
	}
	if err := s.store.AppendAuditOutbox(ctx, ev); err != nil {
		s.log.Error("append client audit", "action", action, "err", err)
	}
}

func errResp(code protocol.ClientError_Code, msg string) *protocol.ClientResponse {
	return &protocol.ClientResponse{
		Kind: &protocol.ClientResponse_Error{Error: &protocol.ClientError{Code: code, Message: msg}},
	}
}

// AuthError is a device authentication failure with the client protocol code.
type AuthError struct {
	Code    protocol.ClientError_Code
	Message string
}

func (e *AuthError) Error() string { return e.Message }

// AuthenticateDevice verifies a device request for a non-clientapi protocol
// (for example overlay join/sync/heartbeat/audit). The caller owns the
// protocol-specific action and maps the returned AuthError code.
func (s *Server) AuthenticateDevice(ctx context.Context, remote peer.ID, auth *protocol.DeviceAuth, action devicecred.Action) (store.User, *protocol.DeviceCredential, store.ClientDevice, error) {
	user, cred, device, resp := s.authenticate(ctx, remote, auth, action)
	if resp != nil {
		protocolErr := resp.GetError()
		if protocolErr == nil {
			return store.User{}, nil, store.ClientDevice{}, &AuthError{
				Code:    protocol.ClientError_CODE_UNAUTHORIZED,
				Message: "device authentication failed",
			}
		}
		return store.User{}, nil, store.ClientDevice{}, &AuthError{
			Code:    protocolErr.Code,
			Message: protocolErr.Message,
		}
	}
	return user, cred, device, nil
}

// CenterPublicKey returns a copy of the marshaled center public key.
func (s *Server) CenterPublicKey() []byte {
	return append([]byte(nil), s.centerPubB...)
}
