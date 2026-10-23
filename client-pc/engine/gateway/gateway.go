// Package gateway 选择出口网关并通过 libp2p 代理协议建立 TCP/UDP 会话。
package gateway

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"time"

	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"

	"github.com/lanmusec/teleporter/client-pc/engine/transport"
	protocol "github.com/lanmusec/teleporter/proto"
	"github.com/lanmusec/teleporter/shared/devicecred"
	"github.com/lanmusec/teleporter/shared/proxyproto"
)

// Gateway 是发现目录中的一个出口网关。
type Gateway struct {
	PeerID      peer.ID
	NetworkUID  uint64
	Addrs       []string
	RelayAddrs  []string
	EgressCIDRs []string
	Version     string
	egress      []*net.IPNet
}

func newGateway(info *protocol.GatewayInfo) (*Gateway, error) {
	if info == nil || len(info.PeerId) == 0 {
		return nil, errors.New("gateway: missing peer id")
	}
	pid, err := peer.IDFromBytes(info.PeerId)
	if err != nil {
		return nil, fmt.Errorf("gateway: invalid peer id: %w", err)
	}
	g := &Gateway{
		PeerID:      pid,
		NetworkUID:  info.NetworkUid,
		Addrs:       append([]string(nil), info.Addrs...),
		RelayAddrs:  append([]string(nil), info.RelayAddrs...),
		EgressCIDRs: append([]string(nil), info.EgressCidrs...),
		Version:     info.Version,
	}
	for _, s := range g.EgressCIDRs {
		_, n, err := net.ParseCIDR(s)
		if err != nil {
			continue
		}
		g.egress = append(g.egress, n)
	}
	return g, nil
}

func (g *Gateway) contains(ip net.IP) bool {
	for _, n := range g.egress {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

type Catalog struct {
	gateways  []*Gateway
	preferred peer.ID
}

func NewCatalog(infos []*protocol.GatewayInfo, preferred string) (*Catalog, error) {
	c := &Catalog{}
	if preferred != "" {
		id, err := peer.Decode(preferred)
		if err != nil {
			return nil, fmt.Errorf("gateway: invalid preferred peer id: %w", err)
		}
		c.preferred = id
	}
	for _, info := range infos {
		g, err := newGateway(info)
		if err != nil || !info.ProxyEnabled {
			continue
		}
		c.gateways = append(c.gateways, g)
	}
	return c, nil
}

func (c *Catalog) Empty() bool { return c == nil || len(c.gateways) == 0 }

func (c *Catalog) Gateways() []*Gateway {
	if c == nil {
		return nil
	}
	return append([]*Gateway(nil), c.gateways...)
}

// Pick 为 IP 目标选择出口 CIDR 匹配的网关；域名使用用户指定/默认网关。
func (c *Catalog) Pick(host string) (*Gateway, error) {
	if c.Empty() {
		return nil, errors.New("gateway: no gateway available")
	}
	ip := net.ParseIP(host)
	if ip == nil {
		if g := c.preferredGateway(); g != nil {
			return g, nil
		}
		return c.gateways[0], nil
	}
	if g := c.preferredGateway(); g != nil && g.contains(ip) {
		return g, nil
	}
	for _, g := range c.gateways {
		if g.contains(ip) {
			return g, nil
		}
	}
	return nil, fmt.Errorf("gateway: no gateway egresses %s", ip)
}

func (c *Catalog) Default() (*Gateway, error) {
	if c.Empty() {
		return nil, errors.New("gateway: no gateway available")
	}
	if g := c.preferredGateway(); g != nil {
		return g, nil
	}
	return c.gateways[0], nil
}

func (c *Catalog) preferredGateway() *Gateway {
	if c.preferred == "" {
		return nil
	}
	for _, g := range c.gateways {
		if g.PeerID == c.preferred {
			return g
		}
	}
	return nil
}

// ProxyError 是网关代理协议返回的错误。
type ProxyError struct {
	Code    protocol.ProxyError_Code
	Message string
}

func (e *ProxyError) Error() string {
	return fmt.Sprintf("proxy %s: %s", e.Code.String(), e.Message)
}

// ProxyCode 供本地 SOCKS5 服务映射到 REP。
func (e *ProxyError) ProxyCode() protocol.ProxyError_Code { return e.Code }

type transportClient interface {
	Connect(ctx context.Context, id peer.ID, addrs []string) error
	OpenStream(ctx context.Context, id peer.ID, protocolID string) (network.Stream, error)
}

// Dialer 持有设备凭据与网关目录；更新时整体替换（刷新/发现）。
type Dialer struct {
	transport transportClient
	log       *slog.Logger

	mu      sync.RWMutex
	catalog *Catalog
	priv    crypto.PrivKey
	cred    *protocol.DeviceCredential
}

func NewDialer(t *transport.Client, priv crypto.PrivKey, cred *protocol.DeviceCredential, catalog *Catalog, log *slog.Logger) *Dialer {
	return &Dialer{transport: t, priv: priv, cred: cred, catalog: catalog, log: log}
}

func (d *Dialer) Update(catalog *Catalog, priv crypto.PrivKey, cred *protocol.DeviceCredential) {
	d.mu.Lock()
	d.catalog = catalog
	if priv != nil {
		d.priv = priv
	}
	d.cred = cred
	d.mu.Unlock()
}

func (d *Dialer) snapshot() (*Catalog, crypto.PrivKey, *protocol.DeviceCredential, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.catalog == nil || d.priv == nil || d.cred == nil {
		return nil, nil, nil, errors.New("gateway: not unlocked")
	}
	return d.catalog, d.priv, d.cred, nil
}

// DialTCP 建立到目标的代理 TCP 流；CONNECT 成功后返回原始读写流。
func (d *Dialer) DialTCP(ctx context.Context, host string, port uint16) (network.Stream, error) {
	catalog, priv, cred, err := d.snapshot()
	if err != nil {
		return nil, err
	}
	gw, err := catalog.Pick(host)
	if err != nil {
		return nil, err
	}
	stream, err := d.openProxyStream(ctx, gw, priv, cred)
	if err != nil {
		return nil, err
	}
	if err := proxyproto.WriteClient(stream, &protocol.ClientMessage{
		Kind: &protocol.ClientMessage_Connect{Connect: &protocol.ConnectRequest{
			Host: host, Port: uint32(port),
		}},
	}); err != nil {
		stream.Close()
		return nil, fmt.Errorf("gateway: write connect: %w", err)
	}
	resp, err := proxyproto.ReadServer(stream)
	if err != nil {
		stream.Close()
		return nil, fmt.Errorf("gateway: read connect: %w", err)
	}
	if e := resp.GetError(); e != nil {
		stream.Close()
		return nil, &ProxyError{Code: e.GetCode(), Message: e.GetMessage()}
	}
	if resp.GetConnect() == nil {
		stream.Close()
		return nil, errors.New("gateway: unexpected connect response")
	}
	d.log.Debug("proxy tcp connected", "gateway", gw.PeerID.String(), "target", host, "port", port)
	return stream, nil
}

func (d *Dialer) openProxyStream(ctx context.Context, gw *Gateway, priv crypto.PrivKey, cred *protocol.DeviceCredential) (network.Stream, error) {
	if err := d.connectGateway(ctx, gw); err != nil {
		return nil, err
	}
	stream, err := d.transport.OpenStream(ctx, gw.PeerID, protocol.ProxyID)
	if err != nil {
		return nil, err
	}
	ts := time.Now().Unix()
	sig, err := devicecred.SignAuth(priv, cred, devicecred.ActionProxy, gw.PeerID.String(), ts)
	if err != nil {
		stream.Close()
		return nil, err
	}
	raw, err := devicecred.Encode(cred)
	if err != nil {
		stream.Close()
		return nil, err
	}
	if err := proxyproto.WriteClient(stream, &protocol.ClientMessage{
		Kind: &protocol.ClientMessage_Auth{Auth: &protocol.AuthRequest{
			Credential: raw,
			Network:    gw.NetworkUID,
			Timestamp:  ts,
			Signature:  sig,
		}},
	}); err != nil {
		stream.Close()
		return nil, fmt.Errorf("gateway: write auth: %w", err)
	}
	resp, err := proxyproto.ReadServer(stream)
	if err != nil {
		stream.Close()
		return nil, fmt.Errorf("gateway: read auth: %w", err)
	}
	if e := resp.GetError(); e != nil {
		stream.Close()
		return nil, &ProxyError{Code: e.GetCode(), Message: e.GetMessage()}
	}
	if resp.GetAuth() == nil {
		stream.Close()
		return nil, errors.New("gateway: unexpected auth response")
	}
	return stream, nil
}

func (d *Dialer) connectGateway(ctx context.Context, gw *Gateway) error {
	err := d.transport.Connect(ctx, gw.PeerID, gw.Addrs)
	if err == nil {
		return nil
	}
	if len(gw.RelayAddrs) > 0 {
		if rerr := d.transport.Connect(ctx, gw.PeerID, gw.RelayAddrs); rerr == nil {
			d.log.Info("gateway connected via relay", "gateway", gw.PeerID.String())
			return nil
		}
		d.log.Warn("gateway direct/relay connect failed", "gateway", gw.PeerID.String(), "direct_err", err)
	}
	return err
}

// UDPAssoc 是到网关的一个 UDP 关联（单 stream 承载带地址前缀的帧）。
type UDPAssoc struct {
	stream network.Stream
	mu     sync.Mutex
}

func (d *Dialer) OpenUDP(ctx context.Context) (*UDPAssoc, error) {
	catalog, priv, cred, err := d.snapshot()
	if err != nil {
		return nil, err
	}
	gw, err := catalog.Default()
	if err != nil {
		return nil, err
	}
	stream, err := d.openProxyStream(ctx, gw, priv, cred)
	if err != nil {
		return nil, err
	}
	if err := proxyproto.WriteClient(stream, &protocol.ClientMessage{
		Kind: &protocol.ClientMessage_UdpAssociate{UdpAssociate: &protocol.UDPAssociateRequest{}},
	}); err != nil {
		stream.Close()
		return nil, fmt.Errorf("gateway: write udp associate: %w", err)
	}
	resp, err := proxyproto.ReadServer(stream)
	if err != nil {
		stream.Close()
		return nil, fmt.Errorf("gateway: read udp associate: %w", err)
	}
	if e := resp.GetError(); e != nil {
		stream.Close()
		return nil, &ProxyError{Code: e.GetCode(), Message: e.GetMessage()}
	}
	if resp.GetUdpAssociate() == nil {
		stream.Close()
		return nil, errors.New("gateway: unexpected udp associate response")
	}
	return &UDPAssoc{stream: stream}, nil
}

func (a *UDPAssoc) Send(host string, port uint16, data []byte) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	return proxyproto.WriteClient(a.stream, &protocol.ClientMessage{
		Kind: &protocol.ClientMessage_UdpPacket{UdpPacket: &protocol.UDPPacket{
			Host: host, Port: uint32(port), Data: data,
		}},
	})
}

func (a *UDPAssoc) Receive() (string, uint16, []byte, error) {
	resp, err := proxyproto.ReadServer(a.stream)
	if err != nil {
		return "", 0, nil, err
	}
	if e := resp.GetError(); e != nil {
		return "", 0, nil, &ProxyError{Code: e.GetCode(), Message: e.GetMessage()}
	}
	pkt := resp.GetUdpPacket()
	if pkt == nil {
		return "", 0, nil, errors.New("gateway: unexpected udp response")
	}
	return pkt.Host, uint16(pkt.Port), pkt.Data, nil
}

func (a *UDPAssoc) Close() error { return a.stream.Close() }
