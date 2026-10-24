package dnsproxy

import (
	"net/netip"

	"github.com/lanmusec/teleporter/porter/nethelper/internal/model"
)

// Policy decides whether a name may be answered with a fake address and which
// upstream answers are captured. It is immutable; the handler swaps it whole.
type Policy struct {
	Egress   []netip.Prefix
	Suffixes []string
	Fallback bool
}

func (p Policy) InEgress(ip netip.Addr) bool {
	return model.ContainsEgress(p.Egress, ip)
}

func (p Policy) ForceDomain(name string) bool {
	return model.MatchesSuffix(name, p.Suffixes)
}

// AllowsDomainFallback reports whether a negative local answer may be sent to
// the gateway as a domain. Special-use names never qualify.
func (p Policy) AllowsDomainFallback(name string) bool {
	if !p.Fallback || model.IsSpecialName(name) {
		return false
	}
	return true
}

func (p Policy) NeedsGateway(name string, aAnswers []netip.Addr, negative bool) bool {
	if model.IsSpecialName(name) {
		return false
	}
	if p.ForceDomain(name) {
		return true
	}
	for _, ip := range aAnswers {
		if ip.Is4() && p.InEgress(ip) {
			return true
		}
	}
	return negative && p.AllowsDomainFallback(name)
}
