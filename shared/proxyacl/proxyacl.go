// Package proxyacl 实现代理模式的目标型访问控制：目标 CIDR + tcp/udp + 端口，
// 默认拒绝。网络成员自动获得网络级代理权限，具体目标由本规则集逐条授权。
package proxyacl

import (
	"fmt"
	"net"
	"strconv"
	"strings"
)

const (
	ProtocolTCP = "tcp"
	ProtocolUDP = "udp"
)

// Rule 是一条目标型代理规则。Enabled=false 的规则保留配置但不参与匹配。
type Rule struct {
	ID         uint64 `json:"id"`
	NetworkUID uint64 `json:"network_uid"`
	DestCIDR   string `json:"dest_cidr"`
	Protocol   string `json:"protocol"` // tcp | udp
	Ports      string `json:"ports"`    // "443"、"8000-9000,53"，空 = 任意端口
	Enabled    bool   `json:"enabled"`
}

func (r Rule) Validate() error {
	if _, _, err := net.ParseCIDR(r.DestCIDR); err != nil {
		return fmt.Errorf("dest_cidr: invalid CIDR %q", r.DestCIDR)
	}
	switch r.Protocol {
	case ProtocolTCP, ProtocolUDP:
	default:
		return fmt.Errorf("protocol: must be tcp or udp, got %q", r.Protocol)
	}
	if _, err := parsePorts(r.Ports); err != nil {
		return fmt.Errorf("ports: %w", err)
	}
	return nil
}

// Normalize 把目标 CIDR 规范化为网络地址形式（如 192.168.1.5/24 ->
// 192.168.1.0/24），保证内存与 PostgreSQL CIDR 表示一致。
func (r *Rule) Normalize() {
	if _, n, err := net.ParseCIDR(r.DestCIDR); err == nil {
		r.DestCIDR = n.String()
	}
}

type portRange struct{ lo, hi uint16 }

func parsePorts(s string) ([]portRange, error) {
	if strings.TrimSpace(s) == "" {
		return nil, nil
	}
	var out []portRange
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		lo, hi, found := strings.Cut(part, "-")
		l, err := strconv.ParseUint(lo, 10, 16)
		if err != nil || l == 0 {
			return nil, fmt.Errorf("invalid port %q", part)
		}
		h := l
		if found {
			h, err = strconv.ParseUint(hi, 10, 16)
			if err != nil || h < l {
				return nil, fmt.Errorf("invalid port range %q", part)
			}
		}
		out = append(out, portRange{lo: uint16(l), hi: uint16(h)})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no ports parsed")
	}
	return out, nil
}

// Engine 是编译后的规则集；空集默认拒绝。
type Engine struct {
	rules []compiledRule
}

type compiledRule struct {
	id    uint64
	dest  *net.IPNet
	proto string
	ports []portRange
}

func New(rules []Rule) (*Engine, error) {
	e := &Engine{}
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		if err := r.Validate(); err != nil {
			return nil, fmt.Errorf("proxy acl rule %d: %w", r.ID, err)
		}
		_, dest, _ := net.ParseCIDR(r.DestCIDR)
		ports, err := parsePorts(r.Ports)
		if err != nil {
			return nil, fmt.Errorf("proxy acl rule %d: %w", r.ID, err)
		}
		e.rules = append(e.rules, compiledRule{id: r.ID, dest: dest, proto: r.Protocol, ports: ports})
	}
	return e, nil
}

func (e *Engine) RuleCount() int {
	if e == nil {
		return 0
	}
	return len(e.rules)
}

// Allow 返回命中的规则 ID；未命中（含 nil 引擎）为默认拒绝。
func (e *Engine) Allow(dest net.IP, protocol string, port uint16) (uint64, bool) {
	if e == nil || dest == nil {
		return 0, false
	}
	for _, r := range e.rules {
		if r.proto != protocol || !r.dest.Contains(dest) {
			continue
		}
		if len(r.ports) > 0 {
			ok := false
			for _, p := range r.ports {
				if port >= p.lo && port <= p.hi {
					ok = true
					break
				}
			}
			if !ok {
				continue
			}
		}
		return r.id, true
	}
	return 0, false
}

// IsDangerous 报告地址是否属于禁止作为代理出口的目标（回环/链路本地/组播/
// 广播/未指定）。私网与公网地址不在此列。
func IsDangerous(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip.IsUnspecified() || ip.IsLoopback() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		if v4.Equal(net.IPv4bcast) {
			return true
		}
		// 0.0.0.0/8 "this network" 与 240.0.0.0/4 保留段没有实际出口意义。
		if v4[0] == 0 || v4[0] >= 240 {
			return true
		}
	}
	return false
}
