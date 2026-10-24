// Package datapath runs the gVisor netstack attached to a TUN device and
// forwards captured TCP/UDP flows to the local tporter SOCKS5 listener.
package datapath

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/lanmusec/teleporter/porter/nethelper/internal/dnsproxy"
	"github.com/lanmusec/teleporter/porter/nethelper/internal/model"
	"github.com/lanmusec/teleporter/porter/nethelper/internal/routing"
)

const (
	// tunPacketOffset keeps room for the 4-byte address-family header that
	// wireguard/tun prepends on Darwin/BSD. The same offset is valid on
	// Linux and Windows, so both TUN pumps can stay platform-agnostic.
	tunPacketOffset  = 4
	readBatchSize    = 8
	readBufferSize   = 2048
	maxTCPFlows      = 4096
	maxUDPFlows      = 1024
	udpIdleTimeout   = 60 * time.Second
	udpWatchInterval = 15 * time.Second
	dnsIdleTimeout   = 30 * time.Second
	dnsTCPTimeout    = 10 * time.Second
	dnsQueryTimeout  = 5 * time.Second
	dnsUDPBufferSize = 4096
	dnsTCPQuerySize  = 8192
	socksDialTimeout = 15 * time.Second
)

// Device is the packet interface of a platform TUN. wireguard/tun.Device
// implements it; tests use an in-memory implementation.
type Device interface {
	Read(bufs [][]byte, sizes []int, offset int) (n int, err error)
	Write(bufs [][]byte, offset int) (n int, err error)
	Close() error
}

type Config struct {
	SocksAddr   netip.AddrPort
	Egress      []netip.Prefix
	UDPEnabled  bool
	DNSFallback bool
	DNSSuffixes []string
	// UpstreamDNS must contain numeric addresses. Loopback stubs are resolved
	// by the platform backend before the tunnel starts.
	UpstreamDNS []netip.AddrPort
	Logger      *slog.Logger
}

type Stats struct {
	UptimeSeconds int64  `json:"uptime_seconds"`
	TCPActive     int64  `json:"tcp_active"`
	TCPTotal      uint64 `json:"tcp_total"`
	UDPActive     int64  `json:"udp_active"`
	UDPTotal      uint64 `json:"udp_total"`
	DNSQueries    uint64 `json:"dns_queries"`
	DNSErrors     uint64 `json:"dns_errors"`
	SOCKSFailures uint64 `json:"socks_failures"`
	Rejected      uint64 `json:"rejected"`
	FakeIPs       int    `json:"fake_ips"`
}

type counters struct {
	tcpActive     atomic.Int64
	tcpTotal      atomic.Uint64
	udpActive     atomic.Int64
	udpTotal      atomic.Uint64
	dnsQueries    atomic.Uint64
	dnsErrors     atomic.Uint64
	socksFailures atomic.Uint64
	rejected      atomic.Uint64
}

func normalizeConfig(cfg Config) (Config, error) {
	if !cfg.SocksAddr.IsValid() || cfg.SocksAddr.Port() == 0 || !cfg.SocksAddr.Addr().IsLoopback() {
		return Config{}, errors.New("SOCKS 地址必须是本地回环地址")
	}
	egress, err := routing.Normalize(cfg.Egress)
	if err != nil {
		return Config{}, err
	}
	suffixes, err := model.NormalizeSuffixes(cfg.DNSSuffixes)
	if err != nil {
		return Config{}, err
	}
	if len(cfg.UpstreamDNS) == 0 {
		return Config{}, errors.New("至少需要一个系统 DNS 服务器")
	}
	if len(cfg.UpstreamDNS) > 16 {
		return Config{}, errors.New("系统 DNS 服务器过多")
	}
	seen := make(map[netip.AddrPort]struct{}, len(cfg.UpstreamDNS))
	upstreams := make([]netip.AddrPort, 0, len(cfg.UpstreamDNS))
	for _, addr := range cfg.UpstreamDNS {
		if !addr.IsValid() || addr.Port() == 0 {
			return Config{}, fmt.Errorf("DNS 服务器地址无效: %s", addr)
		}
		ip := addr.Addr()
		if ip.IsUnspecified() || ip.IsMulticast() || ip.IsLoopback() || ip.Zone() != "" {
			return Config{}, fmt.Errorf("DNS 服务器地址不可用: %s", addr)
		}
		if model.FakePool.Contains(ip) {
			return Config{}, fmt.Errorf("DNS 服务器位于 fake-IP 地址池: %s", addr)
		}
		if _, ok := seen[addr]; ok {
			continue
		}
		seen[addr] = struct{}{}
		upstreams = append(upstreams, addr)
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	return Config{
		SocksAddr:   cfg.SocksAddr,
		Egress:      egress,
		UDPEnabled:  cfg.UDPEnabled,
		DNSFallback: cfg.DNSFallback,
		DNSSuffixes: suffixes,
		UpstreamDNS: upstreams,
		Logger:      cfg.Logger,
	}, nil
}

func (t *Tunnel) Stats() any {
	return Stats{
		UptimeSeconds: int64(time.Since(t.started).Seconds()),
		TCPActive:     t.stats.tcpActive.Load(),
		TCPTotal:      t.stats.tcpTotal.Load(),
		UDPActive:     t.stats.udpActive.Load(),
		UDPTotal:      t.stats.udpTotal.Load(),
		DNSQueries:    t.stats.dnsQueries.Load(),
		DNSErrors:     t.stats.dnsErrors.Load(),
		SOCKSFailures: t.stats.socksFailures.Load(),
		Rejected:      t.stats.rejected.Load(),
		FakeIPs:       t.handler.MappingCount(),
	}
}

func (t *Tunnel) Warnings() []dnsproxy.Warning {
	return t.handler.Warnings()
}
