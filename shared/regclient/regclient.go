package regclient

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	libp2pprotocol "github.com/libp2p/go-libp2p/core/protocol"
	ma "github.com/multiformats/go-multiaddr"

	"github.com/lanmusec/teleporter/proto"
	"github.com/lanmusec/teleporter/shared/p2p"
)

type Params struct {
	// EnrollToken 是首次入网令牌（tp-enr-...，控制台签发）；
	// 重注册/重启可留空（中心凭 known_peers 识别归属）。
	EnrollToken string
	// EgressCIDRs 是网关可出口的 CIDR；首次注册声明值，此后中心权威。
	EgressCIDRs []string
	RelayAddrs  []string
	Version     string
}

// RegistryError 是 tcenter 返回的应用层错误（与网络/端点无关）。
type RegistryError struct {
	Code    string
	Message string
}

func (e *RegistryError) Error() string {
	return fmt.Sprintf("registry error %s: %s", e.Code, e.Message)
}

// State 是注册中心下发状态的本地快照：代理 ACL、业务配置、设备撤销与 center
// 公钥。由 Sync 巡检与重注册共同维护；读取方视为只读（指针整体替换）。
type State struct {
	Network         string
	NetworkUID      uint64
	ProxyACL        []*protocol.ProxyAclRule
	Config          *protocol.NodeConfig
	Revocations     *protocol.DeviceRevocations
	CenterPublicKey []byte
	Revision        uint64
}

type Client struct {
	host       host.Host
	endpoints  []peer.AddrInfo
	renewEvery time.Duration
	log        *slog.Logger
	kick       chan struct{}

	mu             sync.Mutex
	preferred      int
	state          *State
	relayAddrs     []string
	restartPending bool
}

func New(h host.Host, endpoints []string, renewEvery time.Duration, log *slog.Logger) (*Client, error) {
	if len(endpoints) == 0 {
		return nil, errors.New("regclient: at least one endpoint is required")
	}
	if renewEvery <= 0 {
		return nil, errors.New("regclient: renew interval must be positive")
	}
	eps := make([]peer.AddrInfo, 0, len(endpoints))
	for _, s := range endpoints {
		maAddr, err := ma.NewMultiaddr(s)
		if err != nil {
			return nil, fmt.Errorf("endpoint %q: %w", s, err)
		}
		ai, err := peer.AddrInfoFromP2pAddr(maAddr)
		if err != nil {
			return nil, fmt.Errorf("endpoint %q: %w", s, err)
		}
		eps = append(eps, *ai)
	}
	return &Client{host: h, endpoints: eps, renewEvery: renewEvery, log: log, kick: make(chan struct{}, 1)}, nil
}

// Call 依次尝试端点（从上一次成功的端点开始），耗尽后返回最后一个错误。
func (c *Client) Call(ctx context.Context, req *protocol.Request) (*protocol.Response, error) {
	var lastErr error
	for i := 0; i < len(c.endpoints); i++ {
		idx := (c.preferred + i) % len(c.endpoints)
		resp, err := c.callOne(ctx, c.endpoints[idx], req)
		if err == nil {
			c.mu.Lock()
			c.preferred = idx
			c.mu.Unlock()
			return resp, nil
		}
		var regErr *RegistryError
		if errors.As(err, &regErr) {
			return nil, err
		}
		lastErr = fmt.Errorf("endpoint %s: %w", c.endpoints[idx].ID, err)
		c.log.Warn("registry endpoint failed", "endpoint", c.endpoints[idx].ID.String(), "err", err)
	}
	return nil, lastErr
}

func (c *Client) callOne(ctx context.Context, ep peer.AddrInfo, req *protocol.Request) (*protocol.Response, error) {
	if c.host.Network().Connectedness(ep.ID) != network.Connected {
		cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		err := c.host.Connect(cctx, ep)
		cancel()
		if err != nil {
			return nil, fmt.Errorf("connect: %w", err)
		}
	}

	sctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	stream, err := c.host.NewStream(sctx, ep.ID, libp2pprotocol.ID(protocol.ID))
	if err != nil {
		return nil, fmt.Errorf("open stream: %w", err)
	}
	defer stream.Close()

	if err := protocol.WriteMsg(stream, req); err != nil {
		stream.Reset()
		return nil, err
	}
	var resp protocol.Response
	if err := protocol.ReadMsg(stream, &resp); err != nil {
		stream.Reset()
		return nil, err
	}
	if e := resp.GetError(); e != nil {
		return nil, &RegistryError{Code: e.Code, Message: e.Message}
	}
	return &resp, nil
}

func (c *Client) Register(ctx context.Context, p Params) (*protocol.RegisterResp, error) {
	c.mu.Lock()
	relayAddrs := append(append([]string(nil), p.RelayAddrs...), c.relayAddrs...)
	c.mu.Unlock()

	req := &protocol.Request{
		Kind: &protocol.Request_Register{Register: &protocol.RegisterReq{
			PeerId:        []byte(c.host.ID()),
			Addrs:         p2p.AddrStrings(c.host.Addrs()),
			RelayAddrs:    relayAddrs,
			EgressCidrs:   p.EgressCIDRs,
			Version:       p.Version,
			EnrollToken:   p.EnrollToken,
			ProxyEnabled:  true,
			ProxyProtocol: protocol.ProxyID,
		}},
	}
	resp, err := c.Call(ctx, req)
	if err != nil {
		return nil, err
	}
	r := resp.GetRegister()
	if r == nil {
		return nil, errors.New("unexpected response type for register")
	}
	c.mu.Lock()
	c.state = &State{
		Network:         r.Network,
		NetworkUID:      r.NetworkUid,
		ProxyACL:        r.ProxyAcl,
		Config:          r.Config,
		Revocations:     r.DeviceRevocations,
		CenterPublicKey: r.CenterPublicKey,
		Revision:        r.Revision,
	}
	c.mu.Unlock()

	c.log.Info("registered with tcenter",
		"egress_cidrs", p.EgressCIDRs,
		"proxy_acl", len(r.ProxyAcl),
		"relay_addrs", len(relayAddrs),
		"revision", r.Revision,
	)
	return r, nil
}

// SetRestartPending 设置"待重启"标记（存在已下发但须重启才能生效的配置变更时），
// 随续约上报给中心（控制台标记展示）。
func (c *Client) SetRestartPending(v bool) {
	c.mu.Lock()
	c.restartPending = v
	c.mu.Unlock()
}

func (c *Client) Renew(ctx context.Context) error {
	c.mu.Lock()
	applied := uint64(0)
	if c.state != nil && c.state.Config != nil {
		applied = c.state.Config.ConfigRevision
	}
	pending := c.restartPending
	c.mu.Unlock()

	req := &protocol.Request{
		Kind: &protocol.Request_Renew{Renew: &protocol.RenewReq{
			PeerId:         []byte(c.host.ID()),
			ConfigRevision: applied,
			RestartPending: pending,
		}},
	}
	resp, err := c.Call(ctx, req)
	if err != nil {
		return err
	}
	r := resp.GetRenew()
	if r == nil {
		return errors.New("unexpected response type for renew")
	}
	return nil
}

// Sync 拉取最新代理 ACL、配置与设备撤销快照；revision 变化时整体替换本地状态。
func (c *Client) Sync(ctx context.Context) (bool, error) {
	c.mu.Lock()
	cur := c.state
	c.mu.Unlock()
	if cur == nil {
		return false, nil
	}

	req := &protocol.Request{
		Kind: &protocol.Request_Sync{Sync: &protocol.SyncReq{SinceRevision: cur.Revision}},
	}
	resp, err := c.Call(ctx, req)
	if err != nil {
		return false, err
	}
	r := resp.GetSync()
	if r == nil {
		return false, errors.New("unexpected response type for sync")
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.state == nil || c.state.Revision == r.Revision {
		return false, nil
	}
	next := &State{
		Network:         r.Network,
		NetworkUID:      r.NetworkUid,
		ProxyACL:        r.ProxyAcl,
		Config:          r.Config,
		Revocations:     r.DeviceRevocations,
		CenterPublicKey: r.CenterPublicKey,
		Revision:        r.Revision,
	}
	c.state = next
	return true, nil
}

// ReportProxyAudit 上报一批代理连接审计事件；返回中心确认接收数量。
func (c *Client) ReportProxyAudit(ctx context.Context, events []*protocol.ProxyAuditEvent) error {
	if len(events) == 0 {
		return nil
	}
	resp, err := c.Call(ctx, &protocol.Request{Kind: &protocol.Request_ReportProxyAudit{
		ReportProxyAudit: &protocol.ReportProxyAuditReq{Events: events},
	}})
	if err != nil {
		return err
	}
	r := resp.GetReportProxyAudit()
	if r == nil {
		return errors.New("unexpected response type for report_proxy_audit")
	}
	if int(r.Accepted) != len(events) {
		return fmt.Errorf("proxy audit accepted %d/%d", r.Accepted, len(events))
	}
	return nil
}

// SetRelayAddrs 设置中继可达地址（/p2p-circuit 形式），随下次注册上报。
func (c *Client) SetRelayAddrs(addrs []string) {
	c.mu.Lock()
	c.relayAddrs = append([]string(nil), addrs...)
	c.mu.Unlock()
}

// ForceReRegister 使 Run 循环立即重新注册（例如中继地址变化后）。
func (c *Client) ForceReRegister() {
	c.mu.Lock()
	c.state = nil
	c.mu.Unlock()
	select {
	case c.kick <- struct{}{}:
	default:
	}
}

// State 返回最近一次注册/同步的状态快照（虚拟段分配、路由、ACL、revision）。
func (c *Client) State() *State {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.state
}

// SetRenewEvery 热更续约间隔（中心 NodeConfig 驱动）；立即触发一轮续约/同步
// 使新间隔即时生效。
func (c *Client) SetRenewEvery(d time.Duration) {
	if d <= 0 {
		return
	}
	c.mu.Lock()
	changed := c.renewEvery != d
	c.renewEvery = d
	c.mu.Unlock()
	if changed {
		select {
		case c.kick <- struct{}{}:
		default:
		}
	}
}

func (c *Client) renewInterval() time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.renewEvery
}

// RegisterRelay 上报对外可达地址（region/配额由中心配置，不再自报），
// 返回中心下发的中继业务配置。addrs 由调用方筛选后的通告地址。
func (c *Client) RegisterRelay(ctx context.Context, addrs []string) (*protocol.NodeConfig, error) {
	if len(addrs) == 0 {
		return nil, errors.New("regclient: relay addrs is required")
	}
	req := &protocol.Request{
		Kind: &protocol.Request_RegisterRelay{RegisterRelay: &protocol.RegisterRelayReq{
			PeerId: []byte(c.host.ID()),
			Addrs:  append([]string(nil), addrs...),
		}},
	}
	resp, err := c.Call(ctx, req)
	if err != nil {
		return nil, err
	}
	r := resp.GetRegisterRelay()
	if r == nil {
		return nil, errors.New("unexpected response type for register_relay")
	}
	return r.Config, nil
}

func (c *Client) ListRelays(ctx context.Context) ([]*protocol.Relay, error) {
	req := &protocol.Request{
		Kind: &protocol.Request_ListRelays{ListRelays: &protocol.ListRelaysReq{}},
	}
	resp, err := c.Call(ctx, req)
	if err != nil {
		return nil, err
	}
	r := resp.GetListRelays()
	if r == nil {
		return nil, errors.New("unexpected response type for list_relays")
	}
	return r.Relays, nil
}

// LookupPeer 查询指定网关的可达地址（含中继地址）。
func (c *Client) LookupPeer(ctx context.Context, id peer.ID) (*protocol.LookupPeerResp, error) {
	req := &protocol.Request{
		Kind: &protocol.Request_LookupPeer{LookupPeer: &protocol.LookupPeerReq{PeerId: []byte(id)}},
	}
	resp, err := c.Call(ctx, req)
	if err != nil {
		return nil, err
	}
	r := resp.GetLookupPeer()
	if r == nil {
		return nil, errors.New("unexpected response type for lookup_peer")
	}
	return r, nil
}

// Run 维持注册、心跳与状态同步：注册成功后按 renewEvery 续约并按同频
// 拉取 Sync（路由/ACL 变化即时生效）；续约失败则回到注册重试（含退避）。
func (c *Client) Run(ctx context.Context, params Params) error {
	backoff := time.Second
	for {
		if ctx.Err() != nil {
			return nil
		}
		if c.State() == nil {
			if _, err := c.Register(ctx, params); err != nil {
				c.log.Warn("register failed", "err", err, "retry_in", backoff.String())
				if !sleepCtx(ctx, backoff) {
					return nil
				}
				backoff = min(backoff*2, 30*time.Second)
				continue
			}
			backoff = time.Second
		}

		select {
		case <-ctx.Done():
			return nil
		case <-c.kick:
		case <-time.After(c.renewInterval()):
		}

		if err := c.Renew(ctx); err != nil {
			c.log.Warn("renew failed; will re-register", "err", err)
			c.mu.Lock()
			c.state = nil
			c.mu.Unlock()
			continue
		}
		if changed, err := c.Sync(ctx); err != nil {
			c.log.Warn("state sync failed", "err", err)
		} else if changed {
			st := c.State()
			epoch := uint64(0)
			if st.Revocations != nil {
				epoch = st.Revocations.Epoch
			}
			c.log.Info("state updated", "revision", st.Revision, "proxy_acl", len(st.ProxyACL), "device_epoch", epoch)
		}
	}
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
