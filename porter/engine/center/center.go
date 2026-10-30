// Package center implements the PC client's libp2p enrollment/refresh protocol with tcenter.
package center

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
	ma "github.com/multiformats/go-multiaddr"

	protocol "github.com/lanmusec/teleporter/proto"
	"github.com/lanmusec/teleporter/shared/devicecred"
)

const callTimeout = 15 * time.Second

// Error is an application-level error returned by tcenter.
type Error struct {
	Code    string
	Message string
}

func (e *Error) Error() string { return fmt.Sprintf("center %s: %s", e.Code, e.Message) }

type Client struct {
	host host.Host
	ai   peer.AddrInfo
	log  *slog.Logger
}

func New(h host.Host, endpoint string, log *slog.Logger) (*Client, error) {
	if h == nil || log == nil {
		return nil, errors.New("center: host and logger are required")
	}
	addr, err := ma.NewMultiaddr(endpoint)
	if err != nil {
		return nil, fmt.Errorf("center: parse endpoint: %w", err)
	}
	ai, err := peer.AddrInfoFromP2pAddr(addr)
	if err != nil {
		return nil, fmt.Errorf("center: endpoint must include /p2p/<peer-id>: %w", err)
	}
	return &Client{host: h, ai: *ai, log: log}, nil
}

func (c *Client) CenterPeerID() peer.ID { return c.ai.ID }

type EnrollParams struct {
	Username         string
	Password         string
	DeviceName       string
	Platform         string
	DevicePrivateKey crypto.PrivKey
}

func (c *Client) call(ctx context.Context, req *protocol.ClientRequest) (*protocol.ClientResponse, error) {
	if c.host.Network().Connectedness(c.ai.ID) != network.Connected {
		cctx, cancel := context.WithTimeout(ctx, callTimeout)
		err := c.host.Connect(cctx, c.ai)
		cancel()
		if err != nil {
			return nil, fmt.Errorf("center: connect %s: %w", c.ai.ID, err)
		}
	}
	sctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	stream, err := c.host.NewStream(sctx, c.ai.ID, protocol.ClientID)
	if err != nil {
		return nil, fmt.Errorf("center: open stream: %w", err)
	}
	defer stream.Close()
	if err := protocol.WriteMsg(stream, req); err != nil {
		stream.Reset()
		return nil, fmt.Errorf("center: write request: %w", err)
	}
	var resp protocol.ClientResponse
	if err := protocol.ReadMsg(stream, &resp); err != nil {
		stream.Reset()
		return nil, fmt.Errorf("center: read response: %w", err)
	}
	if e := resp.GetError(); e != nil {
		return nil, &Error{Code: e.GetCode().String(), Message: e.GetMessage()}
	}
	return &resp, nil
}

func (c *Client) Enroll(ctx context.Context, p EnrollParams) (*protocol.EnrollResponse, error) {
	if p.DevicePrivateKey == nil {
		return nil, errors.New("center: device private key is required")
	}
	peerID, err := peer.IDFromPrivateKey(p.DevicePrivateKey)
	if err != nil {
		return nil, fmt.Errorf("center: device peer id: %w", err)
	}
	pub, err := crypto.MarshalPublicKey(p.DevicePrivateKey.GetPublic())
	if err != nil {
		return nil, fmt.Errorf("center: device public key: %w", err)
	}
	c.log.Debug("center enroll", "center", c.ai.ID.String(), "peer", peerID.String())
	resp, err := c.call(ctx, &protocol.ClientRequest{Kind: &protocol.ClientRequest_Enroll{Enroll: &protocol.EnrollRequest{
		Username:        p.Username,
		Password:        p.Password,
		DeviceName:      p.DeviceName,
		Platform:        p.Platform,
		PeerId:          []byte(peerID),
		DevicePublicKey: pub,
	}}})
	if err != nil {
		return nil, err
	}
	r := resp.GetEnroll()
	if r == nil {
		return nil, errors.New("center: unexpected enroll response")
	}
	return r, nil
}

func (c *Client) Refresh(ctx context.Context, priv crypto.PrivKey, cred *protocol.DeviceCredential) (*protocol.RefreshResponse, error) {
	auth, err := c.deviceAuth(priv, cred, devicecred.ActionRefresh)
	if err != nil {
		return nil, err
	}
	c.log.Debug("center refresh", "center", c.ai.ID.String(), "device_id", cred.GetDeviceId())
	resp, err := c.call(ctx, &protocol.ClientRequest{Kind: &protocol.ClientRequest_Refresh{Refresh: &protocol.RefreshRequest{Auth: auth}}})
	if err != nil {
		return nil, err
	}
	r := resp.GetRefresh()
	if r == nil {
		return nil, errors.New("center: unexpected refresh response")
	}
	return r, nil
}

func (c *Client) Discover(ctx context.Context, priv crypto.PrivKey, cred *protocol.DeviceCredential) (*protocol.DiscoverResponse, error) {
	auth, err := c.deviceAuth(priv, cred, devicecred.ActionDiscover)
	if err != nil {
		return nil, err
	}
	resp, err := c.call(ctx, &protocol.ClientRequest{Kind: &protocol.ClientRequest_Discover{Discover: &protocol.DiscoverRequest{Auth: auth}}})
	if err != nil {
		return nil, err
	}
	r := resp.GetDiscover()
	if r == nil {
		return nil, errors.New("center: unexpected discover response")
	}
	return r, nil
}

func (c *Client) deviceAuth(priv crypto.PrivKey, cred *protocol.DeviceCredential, action devicecred.Action) (*protocol.DeviceAuth, error) {
	if priv == nil || cred == nil {
		return nil, errors.New("center: device key and credential are required")
	}
	raw, err := devicecred.Encode(cred)
	if err != nil {
		return nil, err
	}
	ts := time.Now().Unix()
	sig, err := devicecred.SignAuth(priv, cred, action, c.ai.ID.String(), ts)
	if err != nil {
		return nil, fmt.Errorf("center: sign auth: %w", err)
	}
	return &protocol.DeviceAuth{Credential: raw, Timestamp: ts, Signature: sig}, nil
}
