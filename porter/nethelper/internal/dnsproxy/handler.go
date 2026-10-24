// Package dnsproxy implements the TUN-side DNS service: fake-IP rewriting for
// gateway egress, conditional AAAA suppression, and domain fallback for names
// the local resolver cannot answer.
package dnsproxy

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/lanmusec/teleporter/porter/nethelper/internal/model"
)

const (
	fakeTTLSeconds     = 60
	negativeTTLSeconds = 30
)

var ErrInvalidMessage = errors.New("invalid DNS message")

// Upstream exchanges a raw DNS message with the real resolver.
type Upstream interface {
	Exchange(ctx context.Context, query []byte) ([]byte, error)
}

type Warning struct {
	Code   string
	Detail string
}

type Handler struct {
	mu       sync.Mutex
	policy   Policy
	alloc    *Allocator
	upstream Upstream
	warnings map[string]string
}

func NewHandler(policy Policy, alloc *Allocator, upstream Upstream) *Handler {
	return &Handler{policy: policy, alloc: alloc, upstream: upstream, warnings: make(map[string]string)}
}

func (h *Handler) UpdatePolicy(p Policy) {
	h.mu.Lock()
	h.policy = p
	h.mu.Unlock()
	h.alloc.InvalidateIPs(p.InEgress)
	h.alloc.ClearDomains()
}

func (h *Handler) Policy() Policy {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.policy
}

func (h *Handler) Warnings() []Warning {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]Warning, 0, len(h.warnings))
	for code, detail := range h.warnings {
		out = append(out, Warning{Code: code, Detail: detail})
	}
	return out
}

func (h *Handler) Lookup(fake netip.Addr) (Mapping, bool) {
	return h.alloc.Lookup(fake)
}

func (h *Handler) Acquire(fake netip.Addr) (Mapping, bool) {
	return h.alloc.Acquire(fake)
}

func (h *Handler) Release(fake netip.Addr) {
	h.alloc.Release(fake)
}

// MappingCount reports the number of live fake-IP mappings for diagnostics.
func (h *Handler) MappingCount() int {
	return h.alloc.Len()
}

// ErrorResponse builds a SERVFAIL reply preserving the query id and question.
// It returns nil for malformed queries.
func ErrorResponse(raw []byte) []byte {
	req, err := parseQuery(raw)
	if err != nil {
		return nil
	}
	resp, err := build(req, dnsmessage.RCodeServerFailure, nil, nil)
	if err != nil {
		return nil
	}
	return resp
}

type query struct {
	header dnsmessage.Header
	q      dnsmessage.Question
	opt    *dnsmessage.Resource
	raw    []byte
}

func (h *Handler) Handle(ctx context.Context, raw []byte) ([]byte, error) {
	req, err := parseQuery(raw)
	if err != nil {
		return nil, err
	}
	name := normalizeDomain(req.q.Name.String())
	policy := h.Policy()

	switch req.q.Type {
	case dnsmessage.TypeA:
		if isLocalhost(name) {
			return h.localhost(req, name)
		}
		if isUnresolvable(name) {
			return build(req, dnsmessage.RCodeNameError, nil, nil)
		}
		return h.handleA(ctx, req, name, policy)
	case dnsmessage.TypeAAAA:
		if isLocalhost(name) {
			return h.localhost(req, name)
		}
		if isUnresolvable(name) {
			return build(req, dnsmessage.RCodeNameError, nil, nil)
		}
		return h.handleAAAA(ctx, req, name, policy)
	default:
		return h.upstream.Exchange(ctx, raw)
	}
}

func (h *Handler) handleA(ctx context.Context, req *query, name string, policy Policy) ([]byte, error) {
	if model.IsSpecialName(name) {
		return h.upstream.Exchange(ctx, req.raw)
	}
	if policy.ForceDomain(name) {
		return h.domainFallback(req, name)
	}
	respBytes, err := h.upstream.Exchange(ctx, req.raw)
	if err != nil {
		return build(req, dnsmessage.RCodeServerFailure, nil, nil)
	}
	resp, answers, err := parseResponse(respBytes)
	if err != nil {
		return build(req, dnsmessage.RCodeServerFailure, nil, nil)
	}
	var aRecords []dnsmessage.Resource
	var realIPs []netip.Addr
	for _, rr := range answers {
		if rr.Header.Type != dnsmessage.TypeA {
			continue
		}
		body, ok := rr.Body.(*dnsmessage.AResource)
		if !ok {
			continue
		}
		aRecords = append(aRecords, rr)
		realIPs = append(realIPs, netip.AddrFrom4(body.A))
	}
	negative := resp.RCode == dnsmessage.RCodeNameError ||
		(resp.RCode == dnsmessage.RCodeSuccess && len(aRecords) == 0)
	if negative && policy.AllowsDomainFallback(name) {
		return h.domainFallback(req, name)
	}
	if resp.RCode != dnsmessage.RCodeSuccess || !hasEgress(realIPs, policy) {
		return respBytes, nil
	}
	out := make([]dnsmessage.Resource, 0, len(answers))
	for _, rr := range answers {
		switch rr.Header.Type {
		case dnsmessage.TypeCNAME:
			out = append(out, rr)
		case dnsmessage.TypeA:
			body, ok := rr.Body.(*dnsmessage.AResource)
			if !ok {
				continue
			}
			ip := netip.AddrFrom4(body.A)
			if !policy.InEgress(ip) {
				out = append(out, rr)
				continue
			}
			fake, err := h.alloc.AllocateIP(ip, fakeTTLSeconds*time.Second)
			if err != nil {
				h.addWarning("fake_ip_exhausted", err.Error())
				return build(req, dnsmessage.RCodeServerFailure, nil, nil)
			}
			out = append(out, fakeAFor(rr.Header.Name, fake))
		}
	}
	hdr := requestHeader(req.header)
	hdr.RCode = dnsmessage.RCodeSuccess
	return buildWithHeader(req, hdr, out, nil)
}

func (h *Handler) handleAAAA(ctx context.Context, req *query, name string, policy Policy) ([]byte, error) {
	if model.IsSpecialName(name) {
		return h.upstream.Exchange(ctx, req.raw)
	}
	if policy.ForceDomain(name) {
		return build(req, dnsmessage.RCodeSuccess, nil, negativeSOA(req.q.Name))
	}
	aQuery, err := aQueryFor(req)
	if err != nil {
		return build(req, dnsmessage.RCodeServerFailure, nil, nil)
	}
	aRespBytes, err := h.upstream.Exchange(ctx, aQuery)
	if err != nil {
		return build(req, dnsmessage.RCodeServerFailure, nil, nil)
	}
	aResp, answers, err := parseResponse(aRespBytes)
	if err != nil {
		return build(req, dnsmessage.RCodeServerFailure, nil, nil)
	}
	if aResp.RCode != dnsmessage.RCodeSuccess && aResp.RCode != dnsmessage.RCodeNameError {
		return build(req, dnsmessage.RCodeServerFailure, nil, nil)
	}
	var ips []netip.Addr
	for _, rr := range answers {
		if rr.Header.Type != dnsmessage.TypeA {
			continue
		}
		if body, ok := rr.Body.(*dnsmessage.AResource); ok {
			ips = append(ips, netip.AddrFrom4(body.A))
		}
	}
	negative := aResp.RCode == dnsmessage.RCodeNameError || len(ips) == 0
	if !policy.NeedsGateway(name, ips, negative) {
		return h.upstream.Exchange(ctx, req.raw)
	}
	return build(req, dnsmessage.RCodeSuccess, nil, negativeSOA(req.q.Name))
}

func (h *Handler) domainFallback(req *query, name string) ([]byte, error) {
	fake, err := h.alloc.AllocateDomain(name, fakeTTLSeconds*time.Second)
	if err != nil {
		h.addWarning("fake_ip_exhausted", err.Error())
		return build(req, dnsmessage.RCodeServerFailure, nil, nil)
	}
	n, _ := dnsmessage.NewName(name + ".")
	return build(req, dnsmessage.RCodeSuccess, []dnsmessage.Resource{fakeAFor(n, fake)}, nil)
}

func (h *Handler) localhost(req *query, name string) ([]byte, error) {
	n, _ := dnsmessage.NewName(name + ".")
	switch req.q.Type {
	case dnsmessage.TypeA:
		return build(req, dnsmessage.RCodeSuccess, []dnsmessage.Resource{fakeAFor(n, netip.MustParseAddr("127.0.0.1"))}, nil)
	case dnsmessage.TypeAAAA:
		return build(req, dnsmessage.RCodeSuccess, []dnsmessage.Resource{fakeAAAAFor(n, netip.MustParseAddr("::1"))}, nil)
	default:
		return build(req, dnsmessage.RCodeNameError, nil, nil)
	}
}

func (h *Handler) addWarning(code, detail string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.warnings[code] = detail
}

func hasEgress(ips []netip.Addr, policy Policy) bool {
	for _, ip := range ips {
		if ip.Is4() && policy.InEgress(ip) {
			return true
		}
	}
	return false
}

func isLocalhost(name string) bool {
	return name == "localhost" || strings.HasSuffix(name, ".localhost")
}

func isUnresolvable(name string) bool {
	for _, s := range []string{"local", "invalid", "test"} {
		if name == s || strings.HasSuffix(name, "."+s) {
			return true
		}
	}
	return false
}

func parseQuery(raw []byte) (*query, error) {
	var p dnsmessage.Parser
	hdr, err := p.Start(raw)
	if err != nil {
		return nil, ErrInvalidMessage
	}
	if hdr.Response || hdr.OpCode != 0 {
		return nil, ErrInvalidMessage
	}
	qs, err := p.AllQuestions()
	if err != nil || len(qs) != 1 {
		return nil, ErrInvalidMessage
	}
	if qs[0].Class != dnsmessage.ClassINET {
		return nil, ErrInvalidMessage
	}
	// Walk the remaining sections so an EDNS OPT record can be echoed in
	// synthesized responses.
	if err := p.SkipAllAnswers(); err != nil {
		return nil, ErrInvalidMessage
	}
	if err := p.SkipAllAuthorities(); err != nil {
		return nil, ErrInvalidMessage
	}
	adds, err := p.AllAdditionals()
	if err != nil {
		return nil, ErrInvalidMessage
	}
	q := &query{header: hdr, q: qs[0], raw: raw}
	for i := range adds {
		if adds[i].Header.Type == dnsmessage.TypeOPT {
			q.opt = &adds[i]
			break
		}
	}
	return q, nil
}

func aQueryFor(req *query) ([]byte, error) {
	hdr := dnsmessage.Header{ID: req.header.ID, RecursionDesired: true}
	b := dnsmessage.NewBuilder(nil, hdr)
	if err := b.StartQuestions(); err != nil {
		return nil, err
	}
	q := dnsmessage.Question{Name: req.q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}
	if err := b.Question(q); err != nil {
		return nil, err
	}
	return b.Finish()
}

func parseResponse(raw []byte) (dnsmessage.Header, []dnsmessage.Resource, error) {
	var p dnsmessage.Parser
	hdr, err := p.Start(raw)
	if err != nil {
		return hdr, nil, err
	}
	if !hdr.Response {
		return hdr, nil, errors.New("upstream response is not a response")
	}
	if err := p.SkipAllQuestions(); err != nil {
		return hdr, nil, err
	}
	answers, err := p.AllAnswers()
	if err != nil {
		return hdr, nil, err
	}
	return hdr, answers, nil
}

func requestHeader(req dnsmessage.Header) dnsmessage.Header {
	return dnsmessage.Header{
		ID:                 req.ID,
		Response:           true,
		OpCode:             req.OpCode,
		RecursionDesired:   req.RecursionDesired,
		RecursionAvailable: true,
	}
}

func build(req *query, rcode dnsmessage.RCode, answers, authorities []dnsmessage.Resource) ([]byte, error) {
	hdr := requestHeader(req.header)
	hdr.RCode = rcode
	return buildWithHeader(req, hdr, answers, authorities)
}

func buildWithHeader(req *query, hdr dnsmessage.Header, answers, authorities []dnsmessage.Resource) ([]byte, error) {
	b := dnsmessage.NewBuilder(nil, hdr)
	b.EnableCompression()
	if err := b.StartQuestions(); err != nil {
		return nil, err
	}
	if err := b.Question(req.q); err != nil {
		return nil, err
	}
	if err := b.StartAnswers(); err != nil {
		return nil, err
	}
	for _, rr := range answers {
		if err := addResource(&b, rr); err != nil {
			return nil, err
		}
	}
	if err := b.StartAuthorities(); err != nil {
		return nil, err
	}
	for _, rr := range authorities {
		if err := addResource(&b, rr); err != nil {
			return nil, err
		}
	}
	if req.opt != nil {
		if err := b.StartAdditionals(); err != nil {
			return nil, err
		}
		if err := addResource(&b, *req.opt); err != nil {
			return nil, err
		}
	}
	return b.Finish()
}

func addResource(b *dnsmessage.Builder, rr dnsmessage.Resource) error {
	switch body := rr.Body.(type) {
	case *dnsmessage.AResource:
		return b.AResource(rr.Header, *body)
	case *dnsmessage.AAAAResource:
		return b.AAAAResource(rr.Header, *body)
	case *dnsmessage.CNAMEResource:
		return b.CNAMEResource(rr.Header, *body)
	case *dnsmessage.SOAResource:
		return b.SOAResource(rr.Header, *body)
	case *dnsmessage.OPTResource:
		return b.OPTResource(rr.Header, *body)
	default:
		return nil
	}
}

func fakeAFor(name dnsmessage.Name, ip netip.Addr) dnsmessage.Resource {
	return dnsmessage.Resource{
		Header: dnsmessage.ResourceHeader{Name: name, Class: dnsmessage.ClassINET, TTL: fakeTTLSeconds},
		Body:   &dnsmessage.AResource{A: ip.As4()},
	}
}

func fakeAAAAFor(name dnsmessage.Name, ip netip.Addr) dnsmessage.Resource {
	return dnsmessage.Resource{
		Header: dnsmessage.ResourceHeader{Name: name, Class: dnsmessage.ClassINET, TTL: fakeTTLSeconds},
		Body:   &dnsmessage.AAAAResource{AAAA: ip.As16()},
	}
}

func negativeSOA(name dnsmessage.Name) []dnsmessage.Resource {
	return []dnsmessage.Resource{{
		Header: dnsmessage.ResourceHeader{Name: name, Class: dnsmessage.ClassINET, TTL: negativeTTLSeconds},
		Body: &dnsmessage.SOAResource{
			NS:      dnsmessage.MustNewName("."),
			MBox:    dnsmessage.MustNewName("."),
			Serial:  1,
			Refresh: negativeTTLSeconds,
			Retry:   negativeTTLSeconds,
			Expire:  negativeTTLSeconds,
			MinTTL:  negativeTTLSeconds,
		},
	}}
}
