package helper

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"github.com/lanmusec/teleporter/shared/helperapi"
)

const (
	maxRoutes            = 256
	maxAccessGrantRoutes = 1024
	defaultMTU           = 1350
)

type captureConfig struct {
	VIP          netip.Addr
	Routes       []netip.Prefix
	TunName      string
	MTU          int
	AccessGrants []accessGrantPlan
}

func parseCaptureConfig(virtualIP string, routes []string, tunName string, mtu int) (*captureConfig, error) {
	return parseCaptureConfigAccessGrants(virtualIP, routes, tunName, mtu, nil)
}

func parseCaptureConfigAccessGrants(virtualIP string, routes []string, tunName string, mtu int, grants []helperapi.AccessGrantRoutePlan) (*captureConfig, error) {
	vip, err := netip.ParseAddr(strings.TrimSpace(virtualIP))
	if err != nil || !vip.Is4() {
		return nil, fmt.Errorf("virtual_ip %q is not IPv4", virtualIP)
	}
	if len(routes) == 0 {
		return nil, errors.New("routes: at least one authorized virtual prefix is required")
	}
	if len(routes) > maxRoutes {
		return nil, fmt.Errorf("routes: at most %d prefixes are allowed", maxRoutes)
	}
	out := make([]netip.Prefix, 0, len(routes))
	for _, raw := range routes {
		p, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err != nil || !p.Addr().Is4() {
			return nil, fmt.Errorf("route %q is not an IPv4 prefix", raw)
		}
		if p != p.Masked() {
			return nil, fmt.Errorf("route %q has host bits set", raw)
		}
		if p.Bits() == 0 {
			return nil, errors.New("routes: default route is not allowed")
		}
		for _, existing := range out {
			if p.Overlaps(existing) {
				return nil, fmt.Errorf("routes %s and %s overlap", p, existing)
			}
		}
		if p.Contains(vip) {
			return nil, fmt.Errorf("routes: %s contains the client virtual IP", p)
		}
		out = append(out, p)
	}
	if !validIfaceName(tunName) {
		return nil, fmt.Errorf("tun_name %q is invalid", tunName)
	}
	if mtu == 0 {
		mtu = defaultMTU
	}
	if mtu < 576 || mtu > 9000 {
		return nil, fmt.Errorf("mtu %d outside [576,9000]", mtu)
	}
	plans, err := parseAccessGrantPlans(out, vip, grants)
	if err != nil {
		return nil, err
	}
	return &captureConfig{VIP: vip, Routes: out, TunName: tunName, MTU: mtu, AccessGrants: plans}, nil
}

func (c *captureConfig) routeStrings() []string {
	out := make([]string, 0, len(c.Routes))
	for _, p := range c.Routes {
		out = append(out, p.String())
	}
	return out
}

func (c *captureConfig) dstAllowed(addr netip.Addr) bool {
	for _, p := range c.Routes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func validIfaceName(name string) bool {
	if name == "" || len(name) > 15 || name == "." || name == ".." {
		return false
	}
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '-', r == '_':
		default:
			return false
		}
	}
	return true
}
