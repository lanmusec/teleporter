// Package acl 实现访问控制规则模型：默认拒绝，逐条授权
// （源虚拟段 -> 目标虚拟段，可选协议与目的端口），两个方向分别授权。
package acl

import (
	"fmt"
	"net"
	"strconv"
	"strings"
)

type Rule struct {
	ID         uint64 `json:"id"`
	SourceVNet string `json:"source_vnet"`
	DestVNet   string `json:"dest_vnet"`
	Protocol   string `json:"protocol"` // tcp | udp | icmp | any
	Ports      string `json:"ports"`    // "80,443,8000-9000"，空 = 任意端口
}

func (r Rule) Validate() error {
	if _, err := parseCIDR(r.SourceVNet); err != nil {
		return fmt.Errorf("source_vnet: %w", err)
	}
	if _, err := parseCIDR(r.DestVNet); err != nil {
		return fmt.Errorf("dest_vnet: %w", err)
	}
	switch r.Protocol {
	case "tcp", "udp", "icmp", "any":
	default:
		return fmt.Errorf("protocol: must be tcp/udp/icmp/any, got %q", r.Protocol)
	}
	if r.Protocol == "icmp" || r.Protocol == "any" {
		if r.Ports != "" {
			return fmt.Errorf("ports: not applicable to protocol %q", r.Protocol)
		}
	}
	if _, err := parsePorts(r.Ports); err != nil {
		return fmt.Errorf("ports: %w", err)
	}
	return nil
}

func parseCIDR(s string) (*net.IPNet, error) {
	_, n, err := net.ParseCIDR(s)
	if err != nil {
		return nil, fmt.Errorf("invalid CIDR %q", s)
	}
	if n.IP.To4() == nil {
		return nil, fmt.Errorf("only IPv4 supported: %q", s)
	}
	return n, nil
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

// Engine 是网关侧的编译后规则集，来源为注册中心下发的规则快照。
type Engine struct {
	rules []compiledRule
}

type compiledRule struct {
	id     uint64
	source *net.IPNet
	dest   *net.IPNet
	proto  uint8 // 0 = any
	ports  []portRange
}

// New 编译规则集；nil 或空 slice 得到"默认拒绝"的空引擎。
func New(rules []Rule) (*Engine, error) {
	e := &Engine{}
	for _, r := range rules {
		c, err := compile(r)
		if err != nil {
			return nil, fmt.Errorf("acl rule %d: %w", r.ID, err)
		}
		e.rules = append(e.rules, c)
	}
	return e, nil
}

func compile(r Rule) (compiledRule, error) {
	if err := r.Validate(); err != nil {
		return compiledRule{}, err
	}
	src, _ := parseCIDR(r.SourceVNet)
	dst, _ := parseCIDR(r.DestVNet)
	ports, err := parsePorts(r.Ports)
	if err != nil {
		return compiledRule{}, err
	}
	var proto uint8
	switch r.Protocol {
	case "tcp":
		proto = 6
	case "udp":
		proto = 17
	case "icmp":
		proto = 1
	}
	return compiledRule{id: r.ID, source: src, dest: dst, proto: proto, ports: ports}, nil
}

func (e *Engine) RuleCount() int {
	if e == nil {
		return 0
	}
	return len(e.rules)
}

// Allow 判定一个跨网数据包；返回命中的规则 ID（0 = 无规则命中，默认拒绝）。
// l4Proto/dstPort 来自数据面解析（ICMP/无端口协议 dstPort 忽略）。
func (e *Engine) Allow(src, dst net.IP, l4Proto uint8, dstPort uint16) (uint64, bool) {
	if e == nil {
		return 0, false
	}
	for _, r := range e.rules {
		if !r.source.Contains(src) || !r.dest.Contains(dst) {
			continue
		}
		if r.proto != 0 && r.proto != l4Proto {
			continue
		}
		if len(r.ports) > 0 {
			if l4Proto != 6 && l4Proto != 17 {
				continue
			}
			ok := false
			for _, p := range r.ports {
				if dstPort >= p.lo && dstPort <= p.hi {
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
