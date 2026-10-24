package dnsproxy

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

type fakeUpstream struct {
	calls     int
	aIPs      []netip.Addr
	aaaaIPs   []netip.Addr
	aRCode    dnsmessage.RCode
	aaaaRCode dnsmessage.RCode
	err       error
}

func (f *fakeUpstream) Exchange(_ context.Context, raw []byte) ([]byte, error) {
	f.calls++
	if f.err != nil {
		return nil, f.err
	}
	req, err := parseQuery(raw)
	if err != nil {
		return nil, err
	}
	var answers []dnsmessage.Resource
	rcode := dnsmessage.RCodeSuccess
	switch req.q.Type {
	case dnsmessage.TypeA:
		rcode = f.aRCode
		for _, ip := range f.aIPs {
			answers = append(answers, testA(req.q.Name, ip))
		}
	case dnsmessage.TypeAAAA:
		rcode = f.aaaaRCode
		for _, ip := range f.aaaaIPs {
			answers = append(answers, testAAAA(req.q.Name, ip))
		}
	}
	return testResponse(req.header.ID, req.q, rcode, answers, nil, nil), nil
}

func testName(t *testing.T, name string) dnsmessage.Name {
	t.Helper()
	n, err := dnsmessage.NewName(name)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func testA(name dnsmessage.Name, ip netip.Addr) dnsmessage.Resource {
	return dnsmessage.Resource{
		Header: dnsmessage.ResourceHeader{Name: name, Class: dnsmessage.ClassINET, TTL: 300},
		Body:   &dnsmessage.AResource{A: ip.As4()},
	}
}

func testAAAA(name dnsmessage.Name, ip netip.Addr) dnsmessage.Resource {
	return dnsmessage.Resource{
		Header: dnsmessage.ResourceHeader{Name: name, Class: dnsmessage.ClassINET, TTL: 300},
		Body:   &dnsmessage.AAAAResource{AAAA: ip.As16()},
	}
}

func testQuery(t *testing.T, name string, qtype dnsmessage.Type, withOPT bool) []byte {
	t.Helper()
	q := dnsmessage.Question{Name: testName(t, name+"."), Type: qtype, Class: dnsmessage.ClassINET}
	hdr := dnsmessage.Header{ID: 42, RecursionDesired: true}
	b := dnsmessage.NewBuilder(nil, hdr)
	if err := b.StartQuestions(); err != nil {
		t.Fatal(err)
	}
	if err := b.Question(q); err != nil {
		t.Fatal(err)
	}
	if err := b.StartAnswers(); err != nil {
		t.Fatal(err)
	}
	if err := b.StartAuthorities(); err != nil {
		t.Fatal(err)
	}
	if withOPT {
		if err := b.StartAdditionals(); err != nil {
			t.Fatal(err)
		}
		if err := b.OPTResource(dnsmessage.ResourceHeader{
			Name: dnsmessage.MustNewName("."), Class: 1232,
		}, dnsmessage.OPTResource{}); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func testResponse(id uint16, q dnsmessage.Question, rcode dnsmessage.RCode, answers, authorities, additionals []dnsmessage.Resource) []byte {
	hdr := dnsmessage.Header{
		ID: id, Response: true, RecursionDesired: true, RecursionAvailable: true, RCode: rcode,
	}
	b := dnsmessage.NewBuilder(nil, hdr)
	b.EnableCompression()
	if err := b.StartQuestions(); err != nil {
		panic(err)
	}
	if err := b.Question(q); err != nil {
		panic(err)
	}
	if err := b.StartAnswers(); err != nil {
		panic(err)
	}
	for _, rr := range answers {
		if err := addResourceTest(&b, rr); err != nil {
			panic(err)
		}
	}
	if err := b.StartAuthorities(); err != nil {
		panic(err)
	}
	for _, rr := range authorities {
		if err := addResourceTest(&b, rr); err != nil {
			panic(err)
		}
	}
	if len(additionals) > 0 {
		if err := b.StartAdditionals(); err != nil {
			panic(err)
		}
		for _, rr := range additionals {
			if err := addResourceTest(&b, rr); err != nil {
				panic(err)
			}
		}
	}
	raw, err := b.Finish()
	if err != nil {
		panic(err)
	}
	return raw
}

func addResourceTest(b *dnsmessage.Builder, rr dnsmessage.Resource) error {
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

type parsed struct {
	header      dnsmessage.Header
	questions   []dnsmessage.Question
	answers     []dnsmessage.Resource
	authorities []dnsmessage.Resource
	additionals []dnsmessage.Resource
}

func parseAll(t *testing.T, raw []byte) parsed {
	t.Helper()
	var p dnsmessage.Parser
	hdr, err := p.Start(raw)
	if err != nil {
		t.Fatal(err)
	}
	qs, err := p.AllQuestions()
	if err != nil {
		t.Fatal(err)
	}
	answers, err := p.AllAnswers()
	if err != nil {
		t.Fatal(err)
	}
	authorities, err := p.AllAuthorities()
	if err != nil {
		t.Fatal(err)
	}
	adds, err := p.AllAdditionals()
	if err != nil {
		t.Fatal(err)
	}
	return parsed{header: hdr, questions: qs, answers: answers, authorities: authorities, additionals: adds}
}

func testHandler(t *testing.T, egress []string, suffixes []string, fallback bool, up *fakeUpstream) (*Handler, *Allocator) {
	t.Helper()
	var prefixes []netip.Prefix
	for _, s := range egress {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			t.Fatal(err)
		}
		prefixes = append(prefixes, p)
	}
	alloc := NewAllocator(netip.MustParsePrefix("198.18.0.0/16"))
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	alloc.SetClock(func() time.Time { return now })
	h := NewHandler(Policy{Egress: prefixes, Suffixes: suffixes, Fallback: fallback}, alloc, up)
	return h, alloc
}

func TestRewriteEgressA(t *testing.T) {
	up := &fakeUpstream{aIPs: []netip.Addr{netip.MustParseAddr("10.10.1.5"), netip.MustParseAddr("8.8.8.8")}}
	h, alloc := testHandler(t, []string{"10.10.0.0/16"}, nil, false, up)
	raw, err := h.Handle(context.Background(), testQuery(t, "app.corp", dnsmessage.TypeA, false))
	if err != nil {
		t.Fatal(err)
	}
	got := parseAll(t, raw)
	if got.header.RCode != dnsmessage.RCodeSuccess || len(got.answers) != 2 {
		t.Fatalf("response = %+v", got)
	}
	first, ok := got.answers[0].Body.(*dnsmessage.AResource)
	if !ok {
		t.Fatalf("first answer = %T", got.answers[0].Body)
	}
	fake := netip.AddrFrom4(first.A)
	if !netip.MustParsePrefix("198.18.0.0/16").Contains(fake) {
		t.Fatalf("fake IP = %s", fake)
	}
	if got.answers[0].Header.TTL != fakeTTLSeconds {
		t.Fatalf("fake TTL = %d", got.answers[0].Header.TTL)
	}
	m, ok := alloc.Lookup(fake)
	if !ok || m.Kind != KindIP || m.RealIP.String() != "10.10.1.5" {
		t.Fatalf("mapping = %+v, ok=%v", m, ok)
	}
	second := got.answers[1].Body.(*dnsmessage.AResource)
	if netip.AddrFrom4(second.A).String() != "8.8.8.8" {
		t.Fatalf("non-egress answer rewritten: %s", netip.AddrFrom4(second.A))
	}
}

func TestPreserveCNAME(t *testing.T) {
	qname := testName(t, "alias.corp.")
	target := testName(t, "real.corp.")
	up := &fakeUpstream{}
	up.aIPs = []netip.Addr{netip.MustParseAddr("10.10.1.5")}
	h, _ := testHandler(t, []string{"10.10.0.0/16"}, nil, false, up)
	req, err := parseQuery(testQuery(t, "alias.corp", dnsmessage.TypeA, false))
	if err != nil {
		t.Fatal(err)
	}
	cname := dnsmessage.Resource{
		Header: dnsmessage.ResourceHeader{Name: qname, Class: dnsmessage.ClassINET, TTL: 300},
		Body:   &dnsmessage.CNAMEResource{CNAME: target},
	}
	upRaw := testResponse(req.header.ID, req.q, dnsmessage.RCodeSuccess,
		[]dnsmessage.Resource{cname, testA(target, netip.MustParseAddr("10.10.1.5"))}, nil, nil)
	pipe := &staticUpstream{raw: upRaw}
	h.upstream = pipe
	raw, err := h.Handle(context.Background(), req.raw)
	if err != nil {
		t.Fatal(err)
	}
	got := parseAll(t, raw)
	if len(got.answers) != 2 || got.answers[0].Header.Type != dnsmessage.TypeCNAME {
		t.Fatalf("answers = %+v", got.answers)
	}
}

type staticUpstream struct{ raw []byte }

func (s *staticUpstream) Exchange(context.Context, []byte) ([]byte, error) { return s.raw, nil }

func TestNonEgressAPassthrough(t *testing.T) {
	up := &fakeUpstream{aIPs: []netip.Addr{netip.MustParseAddr("8.8.8.8")}}
	h, _ := testHandler(t, []string{"10.10.0.0/16"}, nil, false, up)
	raw, err := h.Handle(context.Background(), testQuery(t, "example.com", dnsmessage.TypeA, false))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(raw, []byte{8, 8, 8, 8}) {
		t.Fatalf("upstream answer was not preserved: %x", raw)
	}
}

func TestFallbackOnNXDOMAIN(t *testing.T) {
	up := &fakeUpstream{aRCode: dnsmessage.RCodeNameError}
	h, alloc := testHandler(t, []string{"10.10.0.0/16"}, nil, true, up)
	raw, err := h.Handle(context.Background(), testQuery(t, "srv.corp", dnsmessage.TypeA, false))
	if err != nil {
		t.Fatal(err)
	}
	got := parseAll(t, raw)
	if got.header.RCode != dnsmessage.RCodeSuccess || len(got.answers) != 1 {
		t.Fatalf("response = %+v", got)
	}
	fake := netip.AddrFrom4(got.answers[0].Body.(*dnsmessage.AResource).A)
	m, ok := alloc.Lookup(fake)
	if !ok || m.Kind != KindDomain || m.Domain != "srv.corp" {
		t.Fatalf("mapping = %+v, ok=%v", m, ok)
	}
}

func TestFallbackDisabledPreservesNXDOMAIN(t *testing.T) {
	up := &fakeUpstream{aRCode: dnsmessage.RCodeNameError}
	h, _ := testHandler(t, []string{"10.10.0.0/16"}, nil, false, up)
	raw, err := h.Handle(context.Background(), testQuery(t, "srv.corp", dnsmessage.TypeA, false))
	if err != nil {
		t.Fatal(err)
	}
	got := parseAll(t, raw)
	if got.header.RCode != dnsmessage.RCodeNameError || len(got.answers) != 0 {
		t.Fatalf("response = %+v", got)
	}
}

func TestSuffixForcesDomainWithoutUpstream(t *testing.T) {
	up := &fakeUpstream{aIPs: []netip.Addr{netip.MustParseAddr("8.8.8.8")}}
	h, alloc := testHandler(t, []string{"10.10.0.0/16"}, []string{"corp.lan"}, false, up)
	raw, err := h.Handle(context.Background(), testQuery(t, "db.corp.lan", dnsmessage.TypeA, false))
	if err != nil {
		t.Fatal(err)
	}
	got := parseAll(t, raw)
	if len(got.answers) != 1 {
		t.Fatalf("answers = %+v", got.answers)
	}
	fake := netip.AddrFrom4(got.answers[0].Body.(*dnsmessage.AResource).A)
	if m, ok := alloc.Lookup(fake); !ok || m.Kind != KindDomain {
		t.Fatalf("mapping = %+v, ok=%v", m, ok)
	}
	if up.calls != 0 {
		t.Fatalf("upstream calls = %d, want 0", up.calls)
	}
}

func TestSpecialNamesAreNotFaked(t *testing.T) {
	up := &fakeUpstream{aIPs: []netip.Addr{netip.MustParseAddr("10.10.1.5")}}
	h, _ := testHandler(t, []string{"10.10.0.0/16"}, nil, true, up)
	raw, err := h.Handle(context.Background(), testQuery(t, "printer.local", dnsmessage.TypeA, false))
	if err != nil {
		t.Fatal(err)
	}
	got := parseAll(t, raw)
	if got.header.RCode != dnsmessage.RCodeNameError || up.calls != 0 {
		t.Fatalf("response = %+v, calls = %d", got, up.calls)
	}

	raw, err = h.Handle(context.Background(), testQuery(t, "localhost", dnsmessage.TypeA, false))
	if err != nil {
		t.Fatal(err)
	}
	got = parseAll(t, raw)
	if len(got.answers) != 1 {
		t.Fatalf("localhost answers = %+v", got.answers)
	}
	ip := netip.AddrFrom4(got.answers[0].Body.(*dnsmessage.AResource).A)
	if ip.String() != "127.0.0.1" {
		t.Fatalf("localhost = %s", ip)
	}
}

func TestAAAAIsSuppressedForEgress(t *testing.T) {
	up := &fakeUpstream{
		aIPs:    []netip.Addr{netip.MustParseAddr("10.10.1.5")},
		aaaaIPs: []netip.Addr{netip.MustParseAddr("2001:db8::1")},
	}
	h, _ := testHandler(t, []string{"10.10.0.0/16"}, nil, false, up)
	raw, err := h.Handle(context.Background(), testQuery(t, "app.corp", dnsmessage.TypeAAAA, false))
	if err != nil {
		t.Fatal(err)
	}
	got := parseAll(t, raw)
	if got.header.RCode != dnsmessage.RCodeSuccess || len(got.answers) != 0 {
		t.Fatalf("response = %+v", got)
	}
	if len(got.authorities) != 1 || got.authorities[0].Header.Type != dnsmessage.TypeSOA {
		t.Fatalf("authorities = %+v", got.authorities)
	}
	if up.calls != 1 {
		t.Fatalf("upstream calls = %d, want 1", up.calls)
	}
}

func TestAAAAIsPreservedForNonEgress(t *testing.T) {
	up := &fakeUpstream{
		aIPs:    []netip.Addr{netip.MustParseAddr("8.8.8.8")},
		aaaaIPs: []netip.Addr{netip.MustParseAddr("2001:db8::1")},
	}
	h, _ := testHandler(t, []string{"10.10.0.0/16"}, nil, false, up)
	raw, err := h.Handle(context.Background(), testQuery(t, "example.com", dnsmessage.TypeAAAA, false))
	if err != nil {
		t.Fatal(err)
	}
	got := parseAll(t, raw)
	if len(got.answers) != 1 || got.answers[0].Header.Type != dnsmessage.TypeAAAA {
		t.Fatalf("answers = %+v", got.answers)
	}
	if up.calls != 2 {
		t.Fatalf("upstream calls = %d, want 2", up.calls)
	}
}

func TestAAAAFallbackIsSuppressed(t *testing.T) {
	up := &fakeUpstream{aRCode: dnsmessage.RCodeNameError}
	h, _ := testHandler(t, []string{"10.10.0.0/16"}, nil, true, up)
	raw, err := h.Handle(context.Background(), testQuery(t, "srv.corp", dnsmessage.TypeAAAA, false))
	if err != nil {
		t.Fatal(err)
	}
	got := parseAll(t, raw)
	if len(got.answers) != 0 || got.header.RCode != dnsmessage.RCodeSuccess {
		t.Fatalf("response = %+v", got)
	}
}

func TestEDNSIsEchoed(t *testing.T) {
	up := &fakeUpstream{aIPs: []netip.Addr{netip.MustParseAddr("10.10.1.5")}}
	h, _ := testHandler(t, []string{"10.10.0.0/16"}, nil, false, up)
	raw, err := h.Handle(context.Background(), testQuery(t, "app.corp", dnsmessage.TypeA, true))
	if err != nil {
		t.Fatal(err)
	}
	got := parseAll(t, raw)
	if len(got.additionals) != 1 || got.additionals[0].Header.Type != dnsmessage.TypeOPT {
		t.Fatalf("additionals = %+v", got.additionals)
	}
}

func TestUpstreamFailureReturnsSERVFAIL(t *testing.T) {
	up := &fakeUpstream{err: errors.New("boom")}
	h, _ := testHandler(t, []string{"10.10.0.0/16"}, nil, false, up)
	raw, err := h.Handle(context.Background(), testQuery(t, "app.corp", dnsmessage.TypeA, false))
	if err != nil {
		t.Fatal(err)
	}
	if got := parseAll(t, raw); got.header.RCode != dnsmessage.RCodeServerFailure {
		t.Fatalf("rcode = %v", got.header.RCode)
	}
}

func TestInvalidQueriesAreRejected(t *testing.T) {
	up := &fakeUpstream{}
	h, _ := testHandler(t, []string{"10.10.0.0/16"}, nil, false, up)
	if _, err := h.Handle(context.Background(), nil); !errors.Is(err, ErrInvalidMessage) {
		t.Fatalf("error = %v", err)
	}
}
