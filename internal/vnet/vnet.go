// Package vnet 实现虚拟地址分配规则：每个真实网段从地址池按同掩码分配
// 虚拟前缀，保留 host 位，即 虚拟IP = 虚拟前缀 | host位
// （192.168.1.50/24 → 10.240.2.50），双向可逆。
package vnet

import (
	"encoding/binary"
	"fmt"
	"net"
)

type Pool struct {
	cidr *net.IPNet
}

func ParsePool(cidr string) (*Pool, error) {
	n, err := parseCIDR(cidr)
	if err != nil {
		return nil, fmt.Errorf("vnet pool: %w", err)
	}
	return &Pool{cidr: n}, nil
}

func (p *Pool) CIDR() *net.IPNet {
	return p.cidr
}

// ParseSubnet 解析真实网段（IPv4 CIDR）。
func ParseSubnet(s string) (*net.IPNet, error) {
	n, err := parseCIDR(s)
	if err != nil {
		return nil, fmt.Errorf("subnet: %w", err)
	}
	return n, nil
}

func parseCIDR(s string) (*net.IPNet, error) {
	_, n, err := net.ParseCIDR(s)
	if err != nil {
		return nil, err
	}
	ip4 := n.IP.To4()
	if ip4 == nil {
		return nil, fmt.Errorf("%q: only IPv4 is supported", s)
	}
	return &net.IPNet{IP: ip4, Mask: net.CIDRMask(maskSize(n), 32)}, nil
}

func MaskSize(n *net.IPNet) int {
	return maskSize(n)
}

func maskSize(n *net.IPNet) int {
	ones, _ := n.Mask.Size()
	return ones
}

// Allocate 为真实网段 real 从池中分配同掩码虚拟前缀（取最小的空闲前缀）。
// 校验：real 不得与地址池重叠（虚拟段均取自池内）；掩码须在 [池掩码, /30] 内。
func (p *Pool) Allocate(real *net.IPNet, used []*net.IPNet) (*net.IPNet, error) {
	poolOnes := maskSize(p.cidr)
	realMask := maskSize(real)

	if realMask < poolOnes {
		return nil, fmt.Errorf("subnet %s: /%d doesn't fit pool %s", real, realMask, p.cidr)
	}
	if realMask > 30 {
		return nil, fmt.Errorf("subnet %s: /%d out of supported range (pool mask to /30)", real, realMask)
	}
	if Overlaps(real, p.cidr) {
		return nil, fmt.Errorf("subnet %s overlaps vnet pool %s", real, p.cidr)
	}

	base := ipToUint32(p.cidr.IP)
	block := uint32(1) << (32 - realMask)
	count := 1 << (realMask - poolOnes)
	for i := 0; i < count; i++ {
		cand := &net.IPNet{IP: uint32ToIP(base + uint32(i)*block), Mask: net.CIDRMask(realMask, 32)}
		conflict := false
		for _, u := range used {
			if Overlaps(cand, u) {
				conflict = true
				break
			}
		}
		if !conflict {
			return cand, nil
		}
	}
	return nil, fmt.Errorf("vnet pool %s exhausted for /%d", p.cidr, realMask)
}

// GatewayVIP 返回虚拟前缀的首个可用地址（network+1），作为网关在该虚拟段内的地址。
func GatewayVIP(vnet *net.IPNet) net.IP {
	return uint32ToIP(ipToUint32(vnet.IP) + 1)
}

// Translate 在真实网段与其虚拟前缀之间转换地址（保留 host 位，双向可逆）。
func Translate(ip net.IP, from, to *net.IPNet) net.IP {
	host := ipToUint32(ip) &^ maskToUint32(from.Mask)
	return uint32ToIP(ipToUint32(to.IP) | host)
}

func Overlaps(a, b *net.IPNet) bool {
	return a.Contains(b.IP) || b.Contains(a.IP)
}

func ipToUint32(ip net.IP) uint32 {
	ip4 := ip.To4()
	if ip4 == nil {
		return 0
	}
	return binary.BigEndian.Uint32(ip4)
}

func maskToUint32(m net.IPMask) uint32 {
	if len(m) == net.IPv6len {
		m = m[net.IPv6len-net.IPv4len:]
	}
	return binary.BigEndian.Uint32(m)
}

func uint32ToIP(v uint32) net.IP {
	ip := make(net.IP, net.IPv4len)
	binary.BigEndian.PutUint32(ip, v)
	return ip
}
