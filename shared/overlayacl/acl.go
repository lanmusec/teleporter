// Package overlayacl normalizes and validates overlay ACL rules shared by the
// center control plane and data-plane gateways.
package overlayacl

import (
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	protocol "github.com/lanmusec/teleporter/proto"
)

// Action is a normalized ACL verdict.
type Action string

const (
	ActionAllow Action = "allow"
	ActionDeny  Action = "deny"
)

// Protocol is a normalized IPv4 transport protocol.
type Protocol string

const (
	ProtocolAny  Protocol = "any"
	ProtocolTCP  Protocol = "tcp"
	ProtocolUDP  Protocol = "udp"
	ProtocolICMP Protocol = "icmp"
)

// ParseAction accepts the allow/deny and accept/drop spellings.
func ParseAction(value string) (Action, error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "allow", "accept":
		return ActionAllow, nil
	case "deny", "drop":
		return ActionDeny, nil
	default:
		return "", fmt.Errorf("unsupported action %q", value)
	}
}

// ParseProtocol normalizes an empty protocol to "any".
func ParseProtocol(value string) (Protocol, error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", "any", "all":
		return ProtocolAny, nil
	case "tcp":
		return ProtocolTCP, nil
	case "udp":
		return ProtocolUDP, nil
	case "icmp":
		return ProtocolICMP, nil
	default:
		return "", fmt.Errorf("unsupported protocol %q", value)
	}
}

// ParsePorts validates a port list/ranges ("443", "80,443", "1000-2000").
// It returns normalized tokens usable in an nft set. Ports are only valid for
// TCP/UDP; empty/any/* means no port restriction.
func ParsePorts(protocol Protocol, value string) ([]string, error) {
	value = strings.TrimSpace(value)
	if value == "" || strings.EqualFold(value, "any") || value == "*" {
		return nil, nil
	}
	if protocol != ProtocolTCP && protocol != ProtocolUDP {
		return nil, fmt.Errorf("ports %q require tcp or udp, not %s", value, protocol)
	}
	var out []string
	for _, part := range strings.Split(value, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			return nil, fmt.Errorf("empty port in %q", value)
		}
		if strings.Contains(part, "-") {
			bounds := strings.SplitN(part, "-", 2)
			start, err := parsePort(bounds[0])
			if err != nil {
				return nil, err
			}
			end, err := parsePort(bounds[1])
			if err != nil {
				return nil, err
			}
			if start > end {
				return nil, fmt.Errorf("port range %s is reversed", part)
			}
			out = append(out, fmt.Sprintf("%d-%d", start, end))
			continue
		}
		port, err := parsePort(part)
		if err != nil {
			return nil, err
		}
		out = append(out, strconv.Itoa(port))
	}
	return out, nil
}

func parsePort(value string) (int, error) {
	port, err := strconv.Atoi(strings.TrimSpace(value))
	if err != nil || port < 1 || port > 65535 {
		return 0, fmt.Errorf("invalid port %q", value)
	}
	return port, nil
}

// ValidateRule checks the fields the gateway enforces. Disabled rules are
// ignored. Network/device ownership is checked by callers.
func ValidateRule(rule *protocol.OverlayAclRule) error {
	if rule == nil {
		return errors.New("nil rule")
	}
	if rule.GetNotBefore() < 0 || rule.GetNotAfter() < 0 {
		return errors.New("not_before/not_after must be non-negative Unix seconds")
	}
	if before, after := rule.GetNotBefore(), rule.GetNotAfter(); before > 0 && after > 0 && after <= before {
		return errors.New("not_after must be greater than not_before")
	}
	if !rule.GetEnabled() {
		return nil
	}
	if _, err := ParseIPv4Prefix(rule.GetDestPrefix(), "dest_prefix"); err != nil {
		return err
	}
	if src := strings.TrimSpace(rule.GetSrcPrefix()); src != "" {
		if _, err := ParseIPv4Prefix(src, "src_prefix"); err != nil {
			return err
		}
	}
	protocolName, err := ParseProtocol(rule.GetProtocol())
	if err != nil {
		return err
	}
	if _, err := ParseAction(rule.GetAction()); err != nil {
		return err
	}
	if _, err := ParsePorts(protocolName, rule.GetPorts()); err != nil {
		return err
	}
	return nil
}

// ParseIPv4Prefix parses a masked IPv4 prefix, optionally with surrounding
// whitespace.
func ParseIPv4Prefix(value, field string) (netip.Prefix, error) {
	prefix, err := netip.ParsePrefix(strings.TrimSpace(value))
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("%s %q: %w", field, value, err)
	}
	if !prefix.Addr().Is4() {
		return netip.Prefix{}, fmt.Errorf("%s %q is not IPv4", field, value)
	}
	return prefix.Masked(), nil
}
