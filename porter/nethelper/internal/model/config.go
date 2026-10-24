// Package model defines the net-helper wire configuration and validates every
// value accepted from the desktop client. Fixed capture parameters live here so
// callers cannot choose arbitrary addresses, routes, or MTU values.
package model

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

const (
	ProtocolVersion = "1"
	SchemaVersion   = 1

	FakeIPCIDR = "198.18.0.0/16"
	TUNAddress = "198.18.0.1/16"
	DNSAddress = "198.18.0.2"
	MTU        = 1280

	MaxEgressCIDRs = 1024
	MaxDNSSuffixes = 32
)

var (
	FakePool  = netip.MustParsePrefix(FakeIPCIDR)
	DNSIP     = netip.MustParseAddr(DNSAddress)
	TUNPrefix = netip.MustParsePrefix(TUNAddress)
)

// Error carries a machine-readable reason for the desktop UI.
type Error struct {
	Code    string
	Message string
}

func (e *Error) Error() string { return e.Message }

func newError(code, format string, args ...any) *Error {
	return &Error{Code: code, Message: fmt.Sprintf(format, args...)}
}

// Config is the only mutable input of an apply operation.
type Config struct {
	SocksAddr   string   `json:"socks_addr"`
	EgressCIDRs []string `json:"egress_cidrs"`
	UDPEnabled  bool     `json:"udp_enabled"`
	DNSFallback bool     `json:"dns_fallback"`
	DNSSuffixes []string `json:"dns_suffixes"`
}

type Normalized struct {
	Config      Config
	SocksAddr   netip.AddrPort
	Egress      []netip.Prefix
	DNSSuffixes []string
}

var suffixLabel = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

// ParseConfig validates and normalizes a client apply request.
func ParseConfig(cfg Config) (*Normalized, error) {
	if len(cfg.EgressCIDRs) == 0 {
		return nil, newError("invalid_config", "至少需要一个网关出口网段")
	}
	if len(cfg.EgressCIDRs) > MaxEgressCIDRs {
		return nil, newError("invalid_config", "出口网段最多 %d 个", MaxEgressCIDRs)
	}
	socks, err := parseLoopback(cfg.SocksAddr)
	if err != nil {
		return nil, err
	}
	seen := make(map[netip.Prefix]struct{}, len(cfg.EgressCIDRs))
	egress := make([]netip.Prefix, 0, len(cfg.EgressCIDRs))
	for _, raw := range cfg.EgressCIDRs {
		p, err := parseEgress(raw)
		if err != nil {
			return nil, err
		}
		if _, ok := seen[p]; ok {
			continue
		}
		seen[p] = struct{}{}
		egress = append(egress, p)
	}
	if len(egress) == 0 {
		return nil, newError("invalid_config", "出口网段为空")
	}
	suffixes, err := NormalizeSuffixes(cfg.DNSSuffixes)
	if err != nil {
		return nil, err
	}
	return &Normalized{
		Config: Config{
			SocksAddr:   socks.String(),
			EgressCIDRs: prefixesToStrings(egress),
			UDPEnabled:  cfg.UDPEnabled,
			DNSFallback: cfg.DNSFallback,
			DNSSuffixes: suffixes,
		},
		SocksAddr:   socks,
		Egress:      egress,
		DNSSuffixes: suffixes,
	}, nil
}

func parseLoopback(raw string) (netip.AddrPort, error) {
	host, port, err := net.SplitHostPort(strings.TrimSpace(raw))
	if err != nil {
		return netip.AddrPort{}, newError("invalid_config", "SOCKS 地址无效: %v", err)
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return netip.AddrPort{}, newError("invalid_config", "SOCKS 地址必须是数值 IP")
	}
	if !addr.IsLoopback() {
		return netip.AddrPort{}, newError("invalid_config", "SOCKS 地址必须是回环地址")
	}
	n, err := strconv.Atoi(port)
	if err != nil || n <= 0 || n > 65535 {
		return netip.AddrPort{}, newError("invalid_config", "SOCKS 端口无效")
	}
	return netip.AddrPortFrom(addr, uint16(n)), nil
}

func parseEgress(raw string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(strings.TrimSpace(raw))
	if err != nil {
		return netip.Prefix{}, newError("invalid_config", "出口网段无效: %s", raw)
	}
	p = p.Masked()
	if !p.Addr().Is4() {
		return netip.Prefix{}, newError("invalid_config", "当前仅支持 IPv4 出口网段: %s", raw)
	}
	if p.Bits() == 0 {
		return netip.Prefix{}, newError("invalid_config", "不允许接管默认路由")
	}
	if p.Bits() < 8 {
		return netip.Prefix{}, newError("invalid_config", "出口网段过宽: %s", raw)
	}
	if p.Overlaps(FakePool) {
		return netip.Prefix{}, newError("pool_conflict", "出口网段 %s 与 fake-IP 地址池冲突", raw)
	}
	if isForbidden(p) {
		return netip.Prefix{}, newError("invalid_config", "不允许的出口网段: %s", raw)
	}
	return p, nil
}

func isForbidden(p netip.Prefix) bool {
	addr := p.Addr()
	switch {
	case addr.IsLoopback(),
		addr.IsLinkLocalUnicast(),
		addr.IsLinkLocalMulticast(),
		addr.IsMulticast(),
		addr.IsUnspecified(),
		addr == netip.MustParseAddr("255.255.255.255"),
		p.Overlaps(netip.MustParsePrefix("0.0.0.0/8")):
		return true
	}
	return false
}

// NormalizeSuffixes accepts names such as corp.local or .corp.local and returns
// lowercase suffixes without a leading dot. Wildcards and public suffix rules
// are intentionally not accepted.
func NormalizeSuffixes(raw []string) ([]string, error) {
	if len(raw) > MaxDNSSuffixes {
		return nil, newError("invalid_config", "内网后缀最多 %d 个", MaxDNSSuffixes)
	}
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		s := strings.ToLower(strings.TrimSpace(item))
		s = strings.TrimPrefix(s, ".")
		s = strings.TrimSuffix(s, ".")
		if s == "" {
			continue
		}
		if strings.ContainsAny(s, "*/ \t") || len(s) > 253 {
			return nil, newError("invalid_config", "内网后缀无效: %s", item)
		}
		labels := strings.Split(s, ".")
		for _, label := range labels {
			if !suffixLabel.MatchString(label) {
				return nil, newError("invalid_config", "内网后缀无效: %s", item)
			}
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	if len(out) > MaxDNSSuffixes {
		return nil, newError("invalid_config", "内网后缀最多 %d 个", MaxDNSSuffixes)
	}
	return out, nil
}

func prefixesToStrings(ps []netip.Prefix) []string {
	out := make([]string, 0, len(ps))
	for _, p := range ps {
		out = append(out, p.String())
	}
	return out
}

// ContainsEgress reports whether ip belongs to one of the configured prefixes.
func ContainsEgress(egress []netip.Prefix, ip netip.Addr) bool {
	for _, p := range egress {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// MatchesSuffix reports a label-boundary suffix match.
func MatchesSuffix(name string, suffixes []string) bool {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	for _, s := range suffixes {
		if name == s || strings.HasSuffix(name, "."+s) {
			return true
		}
	}
	return false
}

// IsSpecialName reports names that must never be allocated a fake address.
func IsSpecialName(name string) bool {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	for _, s := range []string{"", "localhost", "local", "invalid", "test"} {
		if name == s || strings.HasSuffix(name, "."+s) {
			return true
		}
	}
	return strings.HasSuffix(name, ".arpa")
}

// ErrorCode extracts the machine code from a validation or apply error.
func ErrorCode(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return "apply_failed"
}
