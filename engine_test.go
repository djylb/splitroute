package splitroute_test

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/djylb/dnsx"
	"github.com/djylb/lifecycle"
	"github.com/djylb/timeshim"
	"github.com/djylb/tunx/pkt"

	"github.com/djylb/splitroute"
)

var (
	errUnknownName    = errors.New("unknown name")
	errReadback       = errors.New("readback failed")
	errStorageOffline = errors.New("storage offline")
)

const (
	officePort      = "office"
	homePort        = "home"
	devicePort      = "device"
	corpTunnelRule  = "DOMAIN-SUFFIX,corp.lan,tunnel"
	matchTunnelRule = "MATCH,tunnel"
	matchDirectRule = "MATCH,direct"
	rejectAll       = "MATCH,reject"
	exitPort        = "exit"
	labPort         = "lab"
	firstPort       = "first"
	secondPort      = "second"
	directName      = "direct.example"
	databaseName    = "db.corp.lan"
)

func pfx(s string) netip.Prefix { return netip.MustParsePrefix(s) }
func addr(s string) netip.Addr  { return netip.MustParseAddr(s) }

// Rules: first hit from the top for names; IP rules become
// ranges with the ones an earlier rule covers left out; MATCH decides the
// rest and must be last; unknown types are refused; GEOIP/GEOSITE without
// geodata are skipped (GEOIP,PRIVATE is ranges).
func TestRules(t *testing.T) {
	t.Parallel()
	rs, err := splitroute.Compile(splitroute.RulesConfig{Rules: []string{
		"DOMAIN,exact.corp.lan,direct",
		corpTunnelRule,
		"DOMAIN-KEYWORD,ads,reject",
		"GEOSITE,cn,direct",
		"IP-CIDR,10.1.0.0/16,direct",
		"IP-CIDR,10.0.0.0/8,tunnel",
		"IP-CIDR,10.1.2.0/24,tunnel", // shadowed by 10.1.0.0/16
		"IP-CIDR,fd00::/8,reject",
		"GEOIP,CN,direct",
		"GEOIP,PRIVATE,direct",
		matchTunnelRule,
	}})
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]splitroute.Action{"exact.corp.lan": splitroute.Direct, "a.corp.lan": splitroute.Tunnel, "corp.lan": splitroute.Tunnel,
		"xads.example": splitroute.Reject, "example.com": splitroute.Tunnel} {
		if a, ok := rs.Name(name); !ok || a != want {
			t.Errorf("%s: %v %v, want %v", name, a, ok, want)
		}
	}
	checkRulePrefixes(t, rs)
	checkRuleValidation(t)
}

func checkRulePrefixes(t *testing.T, rs *splitroute.Rules) {
	t.Helper()
	if !slices.Equal(rs.Prefixes(splitroute.Tunnel), []netip.Prefix{pfx("10.0.0.0/8")}) || !slices.Contains(rs.Prefixes(splitroute.Direct), pfx("10.1.0.0/16")) ||
		!slices.Equal(rs.Prefixes(splitroute.Reject), []netip.Prefix{pfx("fd00::/8")}) || !slices.Contains(rs.Prefixes(splitroute.Direct), pfx("192.168.0.0/16")) ||
		slices.Contains(rs.Prefixes(splitroute.Direct), pfx("10.0.0.0/8")) {
		t.Fatalf("ranges: tunnel %v direct %v reject %v", rs.Prefixes(splitroute.Tunnel), rs.Prefixes(splitroute.Direct), rs.Prefixes(splitroute.Reject))
	}
	if !slices.Equal(rs.Status().Skipped, []string{"GEOSITE,cn,direct", "GEOIP,CN,direct"}) {
		t.Fatalf("skipped %v", rs.Status().Skipped)
	}
}

func checkRuleValidation(t *testing.T) {
	t.Helper()
	none, err := splitroute.Compile(splitroute.RulesConfig{Rules: []string{corpTunnelRule}})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := none.Name("example.com"); ok {
		t.Fatal("no MATCH decides nothing")
	}
	for _, bad := range []string{"IP-CIDR6,::/0,direct", "DOMAIN,a.b,proxy", "IP-CIDR,x,direct", "MATCH,tunnel\nx"} {
		if _, err := splitroute.Compile(splitroute.RulesConfig{Rules: []string{bad}}); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if _, err := splitroute.Compile(splitroute.RulesConfig{Rules: []string{matchDirectRule, "DOMAIN,a.b,tunnel"}}); err == nil {
		t.Error("rule after MATCH accepted")
	}
	if err := (splitroute.Settings{Rules: []string{"DOMAIN,a.b,tunnel"}}).Validate(); err == nil {
		t.Error("name rule without dns accepted")
	}
}

// The fake-ip pool: a name keeps its address; when the pool is full the
// least recently used mapping idle for fakeReuse is reused, never one in
// use; the DNS address and the broadcast address are never handed out.
func TestFakePoolLifetime(t *testing.T) {
	t.Parallel()
	p := splitroute.NewFakePoolForTest(pfx("198.18.0.0/29")) // .1 DNS, .2–.6 fake, .7 broadcast
	now := time.Unix(1000, 0)
	var got [5]netip.Addr
	for i := range got {
		got[i] = p.Lookup(fmt.Sprintf("%c.x", 'a'+i), now)
		if !got[i].IsValid() {
			t.Fatalf("name %d: pool exhausted early", i)
		}
	}
	if got[0] != addr("198.18.0.2") || got[4] != addr("198.18.0.6") {
		t.Fatalf("addresses %v", got)
	}
	checkFakePoolReuse(t, p, now, got)
}

func checkFakePoolReuse(t *testing.T, p splitroute.FakePoolForTest, now time.Time, got [5]netip.Addr) {
	t.Helper()
	if first := p.Lookup("a.x", now); first != got[0] {
		t.Fatal("a name changed its address")
	}
	if p.Lookup("f.x", now.Add(splitroute.FakeReuseForTest-time.Second)).IsValid() {
		t.Fatal("a mapping in use was reused")
	}
	later := now.Add(splitroute.FakeReuseForTest)
	p.Get(got[1], later) // b.x is used by a flow: kept
	reused := p.Lookup("f.x", later)
	name, found := p.Get(got[2], later)
	if reused != got[2] || p.Has("c.x") || !found || name != "f.x" {
		t.Fatalf("reuse took %v", reused)
	}
	if !p.Has("b.x") || p.Size() != len(got) {
		t.Fatal("used mapping evicted")
	}
}

// dnsQuery is a DNS query for name of type typ.
func dnsQuery(name string, typ dnsx.Type) []byte {
	b, err := dnsx.NewQuery(dnsx.Question{Name: name, Type: typ, ID: 7})
	if err != nil {
		panic(err)
	}
	return b
}

// dnsAnswers reads the dnsx.RCode and the A/AAAA addresses of a response; ok
// false when it is not a response to dnsQuery's id.
func dnsAnswers(b []byte) (dnsx.RCode, []netip.Addr, bool) {
	if len(b) < dnsx.HeaderLen || binary.BigEndian.Uint16(b) != 7 || b[2]&0x80 == 0 {
		return 0, nil, false
	}
	var out []netip.Addr
	rc, an := dnsx.RCode(b[3]&0xf), int(binary.BigEndian.Uint16(b[6:]))
	off := dnsAnswerOffset(b)
	for range an {
		if off+12 > len(b) {
			return rc, out, false
		}
		typ, n := dnsx.Type(binary.BigEndian.Uint16(b[off+2:])), int(binary.BigEndian.Uint16(b[off+10:]))
		if n > len(b)-off-12 {
			return rc, out, false
		}
		rd := b[off+12 : off+12+n]
		if ip := dnsAnswerIP(typ, rd); ip.IsValid() {
			out = append(out, ip)
		}
		off += 12 + n
	}
	return rc, out, true
}

func dnsAnswerIP(typ dnsx.Type, data []byte) netip.Addr {
	switch {
	case typ == dnsx.TypeA && len(data) == 4:
		return netip.AddrFrom4([4]byte(data))
	case typ == dnsx.TypeAAAA && len(data) == 16:
		return netip.AddrFrom16([16]byte(data))
	}
	return netip.Addr{}
}

func dnsAnswerOffset(b []byte) int {
	off := dnsx.HeaderLen
	if binary.BigEndian.Uint16(b[4:]) == 1 {
		for off < len(b) && b[off] != 0 {
			off += 1 + int(b[off])
		}
		off += 5
	}
	return off
}

// query is the IP packet of a DNS question from 10.8.0.2:5353 to the DNS
// address.
func query(name string, typ dnsx.Type) []byte {
	return pkt.UDPPacket(netip.MustParseAddrPort("10.8.0.2:5353"), netip.MustParseAddrPort("198.18.0.1:53"), dnsQuery(name, typ))
}

type harness struct {
	clock       *timeshim.Fake
	m           *splitroute.Engine
	a           *splitroute.Attachment
	inj         chan []byte
	asked       chan string
	routes      chan splitroute.Plan
	unverified6 atomic.Bool // inject failed readback after a plan change
}

func sTestClaims(s splitroute.Settings) splitroute.Claims {
	if s.DNS == splitroute.DNSFakeIP && s.Matcher == nil {
		return splitroute.Claims{Suffix: []string{"corp.lan"}}
	}
	return splitroute.Claims{}
}

func newHarness(t *testing.T, s splitroute.Settings, onQuery dnsx.Handler) *harness {
	t.Helper()
	clk := timeshim.NewFake(time.Unix(1000, 0))
	local := func(_ context.Context, name string) ([]netip.Addr, time.Duration, error) {
		switch name {
		case directName:
			return []netip.Addr{addr("192.0.2.1"), addr("2001:db8::1")}, 0, nil
		case databaseName:
			return []netip.Addr{addr("10.7.0.9")}, 0, nil
		}
		return nil, 0, &net.DNSError{IsNotFound: true}
	}
	m, err := splitroute.New(splitroute.Config{Clock: clk, Policy: s, OnLocal: local, OnQuery: onQuery})
	if err != nil {
		t.Fatal(err)
	}
	h := &harness{m: m, clock: clk, inj: make(chan []byte, 8), asked: make(chan string, 8), routes: make(chan splitroute.Plan, 8)}
	resolve := func(_ context.Context, name string, _ any) ([]netip.Addr, time.Duration, error) {
		h.asked <- name
		switch name {
		case databaseName:
			return []netip.Addr{addr("2001:db8::9"), addr("10.1.2.3")}, time.Minute, nil
		case directName:
			return []netip.Addr{addr("192.0.2.1"), addr("2001:db8::1")}, time.Minute, nil
		case "secret.corp.lan":
			return nil, 0, splitroute.ErrRefused
		case "gone.corp.lan":
			return nil, 0, &net.DNSError{Name: name, IsNotFound: true}
		}
		return nil, 0, errUnknownName
	}
	sc := lifecycle.New(t.Context(), lifecycle.CancelOnError())
	if opErr := m.Start(sc, splitroute.StartOptions{}); opErr != nil {
		t.Fatal(opErr)
	}
	h.a, err = m.Attach(sc, splitroute.Port{ID: 1, Name: officePort, Claims: sTestClaims(s), OnResolve: resolve, OnInject: func(b []byte) { h.inj <- b }})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.a.Watch(ctx, func() {
			plan := h.a.Plan()
			h.a.Ack(splitroute.IPv4, splitroute.RouteReceipt{Generation: plan.Generation})
			v6 := splitroute.RouteReceipt{Generation: plan.Generation}
			if h.unverified6.Load() {
				v6 = splitroute.RouteReceipt{Err: errReadback}
			}
			h.a.Ack(splitroute.IPv6, v6)
			h.routes <- plan
		})
	}()
	<-h.routes
	t.Cleanup(func() { cancel(); <-done; h.a.Close(); sc.Close(nil); <-sc.Finished() })
	return h
}

// ask sends a question and returns the parsed answer.
func (h *harness) ask(t *testing.T, name string, typ dnsx.Type) (dnsx.RCode, []netip.Addr) {
	t.Helper()
	payload := h.askWire(t, name, typ)
	rc, out, ok := dnsAnswers(payload)
	if !ok {
		t.Fatalf("not an answer: % x", payload)
	}
	return rc, out
}

func (h *harness) askWire(t *testing.T, name string, typ dnsx.Type) []byte {
	t.Helper()
	return h.askEndpoint(t, netip.MustParseAddrPort("10.8.0.2:5353"),
		netip.MustParseAddrPort("198.18.0.1:53"), dnsQuery(name, typ))
}

func (h *harness) askEndpoint(t *testing.T, from, to netip.AddrPort, q []byte) []byte {
	t.Helper()
	if v, _ := h.a.Outbound(pkt.UDPPacket(from, to, q)); v != splitroute.Drop {
		t.Fatalf("DNS query to %v passed to the channel", to)
	}
	var b []byte
	select {
	case b = <-h.inj:
	case <-time.After(5 * time.Second):
		t.Fatal("no answer")
	}
	src, dst, payload, ok := pkt.UDPPayload(b)
	if !ok || src != to || dst != from {
		t.Fatalf("answer from %v to %v, want %v to %v", src, dst, to, from)
	}
	if from.Addr().Is4() {
		checkSums(t, b)
	} else if pkt.Checksum(b[40:], pkt.Pseudo6(src.Addr(), dst.Addr(), pkt.ProtoUDP, len(b)-40)) != 0 {
		t.Fatal("UDP IPv6 checksum")
	}
	return payload
}

// checkSums verifies the IPv4 header and TCP/UDP checksums of pkt.
func checkSums(t *testing.T, pkt []byte) {
	t.Helper()
	sum := func(b []byte, s uint32) uint16 {
		for len(b) >= 2 {
			s += uint32(binary.BigEndian.Uint16(b))
			b = b[2:]
		}
		if len(b) == 1 {
			s += uint32(b[0]) << 8
		}
		for s > 0xffff {
			s = s>>16 + s&0xffff
		}
		return uint16(s)
	}
	if sum(pkt[:20], 0) != 0xffff {
		t.Fatal("IPv4 header checksum")
	}
	l4 := pkt[20:]
	if len(l4) > math.MaxUint16 {
		t.Fatalf("transport payload too large: %d bytes", len(l4))
	}
	ps := uint32(binary.BigEndian.Uint16(pkt[12:])) + uint32(binary.BigEndian.Uint16(pkt[14:])) +
		uint32(binary.BigEndian.Uint16(pkt[16:])) + uint32(binary.BigEndian.Uint16(pkt[18:])) + uint32(pkt[9]) + uint32(len(l4)&math.MaxUint16)
	if sum(l4, ps) != 0xffff {
		t.Fatal("transport checksum")
	}
}

// tcp is a TCP SYN from src to dst with a valid checksum.
func tcp(src, dst netip.AddrPort) []byte {
	return tcp4Segment(src, dst, 0x02)
}

func tcp4Segment(src, dst netip.AddrPort, flags byte) []byte {
	var seg [20]byte
	binary.BigEndian.PutUint16(seg[0:], src.Port())
	binary.BigEndian.PutUint16(seg[2:], dst.Port())
	seg[12], seg[13] = 5<<4, flags
	const headerLen = 20
	p := pkt.UDPPacket(src, dst, nil)[:headerLen] // an IPv4 header to fill in
	p = append(p[:headerLen:headerLen], seg[:]...)
	p[9] = 6
	binary.BigEndian.PutUint16(p[2:], uint16(headerLen+len(seg)))
	binary.BigEndian.PutUint16(p[10:], 0)
	var s uint32
	for i := 0; i < 20; i += 2 {
		s += uint32(binary.BigEndian.Uint16(p[i:]))
	}
	for s > 0xffff {
		s = s>>16 + s&0xffff
	}
	binary.BigEndian.PutUint16(p[10:], ^uint16(s))
	s = uint32(binary.BigEndian.Uint16(p[12:])) + uint32(binary.BigEndian.Uint16(p[14:])) + uint32(binary.BigEndian.Uint16(p[16:])) + uint32(binary.BigEndian.Uint16(p[18:])) + 6 + 20
	for i := 20; i < 40; i += 2 {
		s += uint32(binary.BigEndian.Uint16(p[i:]))
	}
	for s > 0xffff {
		s = s>>16 + s&0xffff
	}
	binary.BigEndian.PutUint16(p[36:], ^uint16(s))
	return p
}

// fake-ip: a tunnel name is answered with a pool address
// once the exit side resolved it (dns.resolve), its flows are translated
// to the exit address and back with valid checksums; reject names are
// NXDOMAIN, direct names the host's own answer, AAAA of a tunnel name
// empty; an address of the pool without a mapping never leaves.
func TestFakeIPDNSAndTranslation(t *testing.T) {
	t.Parallel()
	h := newHarness(t, splitroute.Settings{DNS: splitroute.DNSFakeIP, Include: []netip.Prefix{pfx("10.50.0.0/16")},
		Rules: []string{corpTunnelRule, "DOMAIN-KEYWORD,ads,reject", matchDirectRule}}, nil)
	if p := h.a.Plan(); !slices.Contains(p.Extra, splitroute.DefaultPool()) || !slices.Contains(p.Include, pfx("10.50.0.0/16")) {
		t.Fatalf("plan %+v", p)
	}
	checkFakeIPCachedAnswer(t, h)
	checkFakeIPDNSDecisions(t, h)
	checkFakeIPTranslation(t, h.a)
}

func checkFakeIPCachedAnswer(t *testing.T, h *harness) {
	t.Helper()
	rc, as := h.ask(t, "DB.corp.lan", dnsx.TypeA)
	if rc != dnsx.RCodeOK || len(as) != 1 || as[0] != addr("198.18.0.2") || <-h.asked != databaseName {
		t.Fatalf("tunnel name: %v %v", rc, as)
	}
	if rc, as := h.ask(t, databaseName, dnsx.TypeA); rc != 0 || len(as) != 1 || as[0] != addr("198.18.0.2") || len(h.asked) != 0 {
		t.Fatalf("second answer re-resolved or changed: %v %v", rc, as)
	}
}

func checkFakeIPDNSDecisions(t *testing.T, h *harness) {
	t.Helper()
	if rc, as := h.ask(t, databaseName, dnsx.TypeAAAA); rc != 0 || len(as) != 0 {
		t.Fatalf("AAAA of a tunnel name: %v %v", rc, as)
	}
	if rc, _ := h.ask(t, "x.ads.example", dnsx.TypeA); rc != dnsx.RCodeNXDomain {
		t.Fatalf("reject: %v", rc)
	}
	if rc, as := h.ask(t, directName, dnsx.TypeAAAA); rc != 0 || !slices.Equal(as, []netip.Addr{addr("2001:db8::1")}) {
		t.Fatalf("direct: %v %v", rc, as)
	}
	if rc, _ := h.ask(t, "secret.corp.lan", dnsx.TypeA); rc != dnsx.RCodeRefused {
		t.Fatalf("scope denied: %v", rc)
	}
	<-h.asked
	if rc, _ := h.ask(t, "gone.corp.lan", dnsx.TypeA); rc != dnsx.RCodeNXDomain {
		t.Fatalf("missing name: %v", rc)
	}
	<-h.asked
}

func checkFakeIPTranslation(t *testing.T, a *splitroute.Attachment) {
	t.Helper()
	local := netip.MustParseAddrPort("10.8.0.2:40000")
	syn := tcp(local, netip.MustParseAddrPort("198.18.0.2:443"))
	if packetVerdict(a.Outbound(syn)) != splitroute.Pass {
		t.Fatal("flow to the fake address dropped")
	}
	if f, _ := pkt.FlowOf(syn); f.Dst != netip.MustParseAddrPort("10.1.2.3:443") {
		t.Fatalf("translated to %v", f.Dst)
	}
	checkSums(t, syn)
	reply := tcp(netip.MustParseAddrPort("10.1.2.3:443"), local)
	a.Inbound(reply)
	if f, _ := pkt.FlowOf(reply); f.Src != netip.MustParseAddrPort("198.18.0.2:443") {
		t.Fatalf("reply from %v", f.Src)
	}
	checkSums(t, reply)
	if packetVerdict(a.Outbound(tcp(local, netip.MustParseAddrPort("198.18.0.77:443")))) != splitroute.Drop {
		t.Fatal("unmapped fake address left")
	}
	other := tcp(local, netip.MustParseAddrPort("10.50.1.1:80"))
	if packetVerdict(a.Outbound(other)) != splitroute.Pass {
		t.Fatal("plain traffic dropped")
	}
	if f, _ := pkt.FlowOf(other); f.Dst.Addr() != addr("10.50.1.1") {
		t.Fatal("plain traffic rewritten")
	}
}

// dns real: the host resolves; a tunnel name's addresses
// get host routes into the device before the answer goes out, and lose
// them after hostLife; a reload keeps applying (plan follows Set).
func TestRealModeHostRoutes(t *testing.T) {
	t.Parallel()
	h := newHarness(t, splitroute.Settings{DNS: splitroute.DNSReal, Rules: []string{corpTunnelRule, "IP-CIDR,10.9.0.0/16,reject"}}, nil)
	rc, as := h.ask(t, databaseName, dnsx.TypeA)
	if rc != 0 || !slices.Equal(as, []netip.Addr{addr("10.7.0.9")}) {
		t.Fatalf("answer %v %v", rc, as)
	}
	p := <-h.routes // installed before the answer was sent
	if !slices.Contains(p.Extra, pfx("10.7.0.9/32")) || !slices.Contains(p.Extra, pfx("198.18.0.1/32")) || !slices.Contains(p.Include, pfx("10.9.0.0/16")) {
		t.Fatalf("plan %+v", p)
	}
	if packetVerdict(h.a.Outbound(tcp(netip.MustParseAddrPort("10.8.0.2:1"), netip.MustParseAddrPort("10.9.1.1:80")))) != splitroute.Drop {
		t.Fatal("reject range passed")
	}
	checkHostRouteExpiryAndReload(t, h)
}

type hostMatcher struct {
	match          func(splitroute.MatchInput) (splitroute.Decision, bool)
	tunnel, direct []netip.Prefix
	reject         []netip.Prefix
}

func (m hostMatcher) Match(in splitroute.MatchInput) (splitroute.Decision, bool) { return m.match(in) }

func (m hostMatcher) Prefixes(action splitroute.Action) []netip.Prefix {
	switch action {
	case splitroute.Direct:
		return m.direct
	case splitroute.Tunnel:
		return m.tunnel
	case splitroute.Reject:
		return m.reject
	}
	return nil
}

func TestInjectedMatcherDNSAndOutbound(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name string
		mode splitroute.DNSMode
	}{{"realIP", splitroute.DNSReal}, {"fake", splitroute.DNSFakeIP}} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			const port = 8443
			realIP := addr("10.1.2.3")
			calls := make(chan splitroute.MatchInput, 8)
			matcher := hostMatcher{
				tunnel: []netip.Prefix{pfx("10.50.0.0/16")},
				direct: []netip.Prefix{pfx("192.0.2.0/24")},
				reject: []netip.Prefix{pfx("203.0.113.0/24")},
				match: func(in splitroute.MatchInput) (splitroute.Decision, bool) {
					if in.Domain != databaseName {
						if in.DNS && in.Domain == directName {
							return splitroute.Decision{Action: splitroute.Direct}, true
						}
						if in.IP == addr("10.50.0.1") {
							calls <- in
							return splitroute.Decision{Action: splitroute.Tunnel}, true
						}
						return splitroute.Decision{}, false
					}
					calls <- in
					d := splitroute.Decision{Action: splitroute.Tunnel, Exit: officePort}
					if in.DNS {
						if in.IP.IsValid() && in.IP != realIP {
							return splitroute.Decision{Action: splitroute.Reject}, true
						}
						if test.mode == splitroute.DNSFakeIP {
							return splitroute.Decision{Action: splitroute.Tunnel, Exit: officePort, Deferred: true}, true // port-based rule cannot match DNS
						}
						d.Deferred = true
					} else if in.IP != realIP || in.Port != port || in.Protocol != pkt.ProtoTCP {
						return splitroute.Decision{Action: splitroute.Reject}, true
					}
					return d, true
				},
			}
			h := newHarness(t, splitroute.Settings{DNS: test.mode, Matcher: matcher, Rules: []string{"invalid built-in rule"}}, nil)
			if plan := h.a.Plan(); !slices.Equal(plan.Include, slices.Concat(matcher.tunnel, matcher.reject)) || !slices.Equal(plan.Exclude, matcher.direct) {
				t.Fatalf("matcher plan: %+v", plan)
			}
			if err := h.m.RefreshGeo(); err != nil || h.m.RuleStatus().NeedsGeoSite {
				t.Fatalf("refresh changed injected policy: %v %v", err, h.m.RuleStatus())
			}
			if code, addresses := h.ask(t, directName, dnsx.TypeA); code != 0 || !slices.Equal(addresses, []netip.Addr{addr("192.0.2.1")}) {
				t.Fatalf("direct DNS answer: %v %v", code, addresses)
			}
			code, addresses := h.ask(t, databaseName, dnsx.TypeA)
			dst := realIP
			if test.mode == splitroute.DNSFakeIP {
				dst = addr("198.18.0.2")
			}
			if code != 0 || !slices.Equal(addresses, []netip.Addr{dst}) || <-h.asked != databaseName {
				t.Fatalf("protected DNS answer: %v %v", code, addresses)
			}
			for _, expected := range []netip.Addr{{}, realIP} {
				if got := <-calls; got != (splitroute.MatchInput{Domain: databaseName, DNS: true, IP: expected}) {
					t.Fatalf("DNS attributes: %+v", got)
				}
			}
			checkInjectedFlows(t, h.a, dst, realIP, port, calls)
			if test.mode == splitroute.DNSReal {
				if code, ips := h.ask(t, databaseName, dnsx.TypeAAAA); code != dnsx.RCodeNXDomain || len(ips) != 0 {
					t.Fatalf("resolved IP evaded a DNS rule: %v %v", code, ips)
				}
			}
		})
	}
}

func checkInjectedFlows(t *testing.T, a *splitroute.Attachment, dst, realIP netip.Addr, port uint16, calls <-chan splitroute.MatchInput) {
	t.Helper()
	src := netip.MustParseAddrPort("10.8.0.2:40000")
	target := netip.AddrPortFrom(dst, port)
	allowed := tcp(src, target)
	if packetVerdict(a.Outbound(allowed)) != splitroute.Pass {
		t.Fatal("matching flow was rejected")
	}
	if flow, ok := pkt.FlowOf(allowed); !ok || flow.Dst != netip.AddrPortFrom(realIP, port) {
		t.Fatalf("allowed destination = %v", flow.Dst)
	}
	checkSums(t, allowed)
	if got := <-calls; got != (splitroute.MatchInput{Ingress: officePort, Domain: databaseName, IP: realIP, Port: port, Protocol: pkt.ProtoTCP}) {
		t.Fatalf("flow attributes: %+v", got)
	}
	for _, b := range [][]byte{tcp(src, netip.AddrPortFrom(dst, 80)), pkt.UDPPacket(src, target, nil)} {
		if packetVerdict(a.Outbound(b)) != splitroute.Drop {
			t.Fatal("flow with the wrong port or protocol escaped")
		}
		<-calls
		if flow, _ := pkt.FlowOf(b); flow.Dst.Addr() != dst {
			t.Fatal("rejected packet was rewritten")
		}
	}
	ipOnly := addr("10.50.0.1")
	if packetVerdict(a.Outbound(tcp(src, netip.AddrPortFrom(ipOnly, 443)))) != splitroute.Pass {
		t.Fatal("IP-only flow was rejected")
	}
	if got := <-calls; got != (splitroute.MatchInput{Ingress: officePort, IP: ipOnly, Port: 443, Protocol: pkt.ProtoTCP}) {
		t.Fatalf("IP-only attributes: %+v", got)
	}
}

func checkHostRouteExpiryAndReload(t *testing.T, h *harness) {
	t.Helper()
	clk := h.clock
	if err := clk.WaitPending(t.Context(), 1); err != nil {
		t.Fatal(err)
	}
	clk.Advance(splitroute.HostLifeForTest + splitroute.SweepEveryForTest)
	if p := <-h.routes; slices.Contains(p.Extra, pfx("10.7.0.9/32")) {
		t.Fatal("host route kept past its life")
	}
	if err := h.m.SetPolicy(splitroute.Settings{Exit: officePort, Exclude: []netip.Prefix{pfx("192.0.2.0/24")}}); err != nil {
		t.Fatal(err)
	}
	if p := <-h.routes; !p.Global || len(p.Extra) != 0 || !slices.Equal(p.Exclude, []netip.Prefix{pfx("192.0.2.0/24")}) {
		t.Fatalf("reloaded plan %+v", p)
	}
	if strings.Contains(h.m.Settings().Prefix().String(), ":") {
		t.Fatal("pool family")
	}
}

// An installation attempt can complete with one family's gateway still
// wrong. Repeated queries for an existing host must check readback again.
func TestTunnelNameRequiresAppliedFamily(t *testing.T) {
	t.Parallel()
	h := newHarness(t, splitroute.Settings{DNS: splitroute.DNSReal, Rules: []string{matchTunnelRule}}, nil)
	h.unverified6.Store(true)
	for range 2 {
		if code, addrs := h.ask(t, directName, dnsx.TypeAAAA); code != dnsx.RCodeOK || len(addrs) != 0 {
			t.Fatalf("unverified IPv6 route answered %v, %v", addrs, code)
		}
	}
	if code, addrs := h.ask(t, directName, dnsx.TypeA); code != dnsx.RCodeOK || !slices.Equal(addrs, []netip.Addr{addr("192.0.2.1")}) {
		t.Fatalf("working IPv4 route answered %v, %v", addrs, code)
	}
	h.unverified6.Store(false)
	h.a.Ack(splitroute.IPv6, splitroute.RouteReceipt{Generation: h.a.Plan().Generation})
	if code, addrs := h.ask(t, directName, dnsx.TypeAAAA); code != dnsx.RCodeOK || !slices.Equal(addrs, []netip.Addr{addr("2001:db8::1")}) {
		t.Fatalf("verified IPv6 route answered %v, %v", addrs, code)
	}
}

func TestDNSProtocolQueryNotImplemented(t *testing.T) {
	t.Parallel()
	h := newHarness(t, splitroute.Settings{DNS: splitroute.DNSReal, Rules: []string{matchDirectRule}}, nil)
	const axfr dnsx.Type = 252
	if code, answers := h.ask(t, directName, axfr); code != dnsx.RCodeNotImp || len(answers) != 0 {
		t.Fatalf("AXFR: code %v, answers %v", code, answers)
	}
}

// the private names resolver is asked first (its names and the
// NXDOMAIN of its suffix); other names go on to the rules.
func TestNamesAskedFirst(t *testing.T) {
	t.Parallel()
	names := func(q []byte) ([]byte, bool) {
		x, _, _ := dnsx.ParseQuery(q)
		switch x.Name {
		case "web.private.test":
			return dnsx.Reply(x, dnsx.RCodeOK, []dnsx.Record{{
				Name: "web.private.test.", Type: dnsx.TypeA, TTL: time.Minute, Data: addr("127.100.0.7").AsSlice(),
			}}), true
		case "gone.private.test":
			return dnsx.Reply(x, dnsx.RCodeNXDomain, nil), true
		}
		return nil, false
	}
	h := newHarness(t, splitroute.Settings{DNS: splitroute.DNSReal, Include: []netip.Prefix{pfx("10.50.0.0/16")}, Rules: []string{matchDirectRule}}, names)
	if rc, as := h.ask(t, "web.private.test", dnsx.TypeA); rc != dnsx.RCodeOK || len(as) != 1 || as[0] != addr("127.100.0.7") {
		t.Fatalf("name: %v %v", rc, as)
	}
	if rc, _ := h.ask(t, "gone.private.test", dnsx.TypeA); rc != dnsx.RCodeNXDomain {
		t.Fatalf("NX: %v", rc)
	}
	if rc, as := h.ask(t, directName, dnsx.TypeA); rc != dnsx.RCodeOK || len(as) != 1 || as[0] != addr("192.0.2.1") {
		t.Fatalf("other names: %v %v", rc, as)
	}
}

// claimed names keep their answer under an active exit and under rules that
// would tunnel them; a revoked claim and plain names take the rule table.
func TestNamesClaimBeforeExitAndRules(t *testing.T) {
	t.Parallel()
	var granted atomic.Bool
	granted.Store(true)
	names := func(q []byte) ([]byte, bool) {
		x, _, _ := dnsx.ParseQuery(q)
		switch {
		case x.Name == "app.granted.test" && granted.Load():
			return dnsx.Reply(x, dnsx.RCodeOK, []dnsx.Record{{
				Name: "app.granted.test.", Type: dnsx.TypeA, TTL: time.Minute, Data: addr("10.60.0.7").AsSlice(),
			}}), true
		case x.Name == "x.denied.test":
			return dnsx.Reply(x, dnsx.RCodeRefused, nil), true
		}
		return nil, false
	}
	h := newHarness(t, splitroute.Settings{Exit: officePort, DNS: splitroute.DNSReal, Rules: []string{"DOMAIN-SUFFIX,granted.test,tunnel", matchDirectRule}}, names)
	if rc, as := h.ask(t, "app.granted.test", dnsx.TypeA); rc != dnsx.RCodeOK || len(as) != 1 || as[0] != addr("10.60.0.7") {
		t.Fatalf("authorized suffix: %v %v", rc, as)
	}
	if rc, _ := h.ask(t, "x.denied.test", dnsx.TypeA); rc != dnsx.RCodeRefused {
		t.Fatalf("unauthorized suffix: %v", rc)
	}
	if len(h.asked) != 0 {
		t.Fatalf("claimed names reached the exit: %q", <-h.asked)
	}
	granted.Store(false)
	if rc, as := h.ask(t, "app.granted.test", dnsx.TypeA); rc == dnsx.RCodeOK || len(as) != 0 {
		t.Fatalf("revoked suffix kept its answer: %v %v", rc, as)
	}
	if got := <-h.asked; got != "app.granted.test" {
		t.Fatalf("revoked suffix asked %q", got)
	}
	if rc, as := h.ask(t, databaseName, dnsx.TypeA); rc != dnsx.RCodeOK || len(as) != 1 || as[0] != addr("10.1.2.3") {
		t.Fatalf("plain name: %v %v", rc, as)
	}
	if got := <-h.asked; got != databaseName {
		t.Fatalf("plain name asked %q", got)
	}
}

// the fake-ip cursor is saved ahead of the addresses handed out; a
// restart with the same pool continues past every address the last run
// may have handed out, so applications that still cache one never reach
// another name through it.
func TestFakeCursorSurvivesRestart(t *testing.T) {
	t.Parallel()
	sc := lifecycle.New(t.Context(), lifecycle.CancelOnError())
	defer func() { sc.Close(nil); <-sc.Finished() }()
	st := new(memoryCursor)
	clk := timeshim.NewFake(time.Unix(1000, 0))
	run := func() *splitroute.Engine {
		m, err := splitroute.New(splitroute.Config{Clock: clk, Policy: splitroute.Settings{DNS: splitroute.DNSFakeIP}})
		if err != nil {
			t.Fatal(err)
		}
		if err := m.Start(sc, splitroute.StartOptions{Cursor: st}); err != nil {
			t.Fatal(err)
		}
		return m
	}
	m := run()
	var last netip.Addr
	for i := range splitroute.FakeReserveForTest {
		last = splitroute.AllocateFakeForTest(m, fmt.Sprintf("n%d.example", i), clk.Now())
		if !last.IsValid() {
			t.Fatalf("fake IP allocation %d failed", i)
		}
	}
	m2 := run()
	next := splitroute.AllocateFakeForTest(m2, "again.example", clk.Now())
	if !next.IsValid() {
		t.Fatal("fake IP allocation after restart failed")
	}
	if !last.Less(next) {
		t.Fatalf("restart handed out %v, at or before %v of the last run", next, last)
	}
}

type memoryCursor struct{ mark netip.Addr }

func (s *memoryCursor) LoadCursor(netip.Prefix) (netip.Addr, error)   { return s.mark, nil }
func (s *memoryCursor) SaveCursor(_ netip.Prefix, a netip.Addr) error { s.mark = a; return nil }

func TestPolicyValidationErrors(t *testing.T) {
	t.Parallel()
	err := (splitroute.Settings{DNS: 100, Include: []netip.Prefix{{}}, Pool: pfx("::/64"),
		Rules: []string{"unknown", "ALSO-UNKNOWN"}}).Validate()
	var invalid splitroute.Errors
	if !errors.As(err, &invalid) || !errors.Is(err, splitroute.ErrInvalid) || len(invalid) != 5 {
		t.Fatalf("validation errors = %v", err)
	}
	rule, err := splitroute.ParseRule("IP-CIDR,192.0.2.1/24,reject")
	if err != nil || rule.Action != splitroute.Reject {
		t.Fatalf("rule = %+v, %v", rule, err)
	}
}

func TestDNSListenValidation(t *testing.T) {
	t.Parallel()
	parse := netip.MustParseAddrPort
	policy := splitroute.Settings{
		DNS: splitroute.DNSFakeIP, Pool: pfx("198.19.0.3/29"),
		DNSListen: []netip.AddrPort{
			parse("198.19.0.1:5353"),
			parse("[::ffff:198.19.0.1]:5353"),
			{},
			parse("192.0.2.1:0"),
			parse("0.0.0.0:53"),
			parse("[ff02::1]:53"),
			parse("255.255.255.255:53"),
			parse("[fe80::1%eth0]:53"),
			parse("198.19.0.0:53"),
			parse("[::ffff:198.19.0.2]:53"),
			parse("198.19.0.7:53"),
		},
	}
	var invalid splitroute.Errors
	err := policy.Validate()
	if !errors.As(err, &invalid) || !errors.Is(err, splitroute.ErrInvalid) || len(invalid) != len(policy.DNSListen)-1 {
		t.Fatalf("DNSListen errors = %v", err)
	}
	for i, field := range invalid {
		if want := fmt.Sprintf("DNSListen[%d]", i+1); field.Field != want {
			t.Fatalf("error field %q, want %q", field.Field, want)
		}
	}
}

func TestDNSListenUDPEndpoints(t *testing.T) {
	t.Parallel()
	parse := netip.MustParseAddrPort
	want := []netip.AddrPort{
		parse("198.18.0.1:5353"), parse("192.0.2.53:54"),
		parse("[2001:db8::53]:15353"), parse("192.0.2.53:5353"),
	}
	configured := slices.Clone(want)
	configured[1] = parse("[::ffff:192.0.2.53]:54")
	policy := splitroute.Settings{DNS: splitroute.DNSFakeIP, DNSListen: configured}
	if got := policy.DNSEndpoints(); !slices.Equal(got, want) {
		t.Fatalf("effective endpoints = %v, want %v", got, want)
	}
	h := newHarness(t, policy, nil)
	configured[1] = netip.AddrPort{}
	h.m.Settings().DNSListen[0] = netip.AddrPort{}
	h.m.Settings().DNSEndpoints()[2] = netip.AddrPort{}
	h.a.Plan().DNS[0] = netip.Addr{}
	plan := h.a.Plan()
	if !slices.Equal(plan.DNS, []netip.Addr{want[0].Addr(), want[1].Addr(), want[2].Addr()}) ||
		!slices.Equal(plan.Extra, []netip.Prefix{policy.Prefix(), pfx("192.0.2.53/32"), pfx("2001:db8::53/128")}) {
		t.Fatalf("DNS plan addresses = %v, extra = %v", plan.DNS, plan.Extra)
	}
	from4, from6 := parse("10.8.0.2:5353"), parse("[fd00::2]:5353")
	for _, endpoint := range want {
		from := from4
		if endpoint.Addr().Is6() {
			from = from6
		}
		wire := h.askEndpoint(t, from, endpoint, dnsQuery(directName, dnsx.TypeA))
		if code, ips, ok := dnsAnswers(wire); !ok || code != dnsx.RCodeOK || !slices.Equal(ips, []netip.Addr{addr("192.0.2.1")}) {
			t.Fatalf("DNS answer from %v = %v, %v", endpoint, ips, code)
		}
	}
	for _, endpoint := range []netip.AddrPort{parse("192.0.2.53:53"), parse("192.0.2.54:54")} {
		if got, _ := h.a.Outbound(pkt.UDPPacket(from4, endpoint, dnsQuery(directName, dnsx.TypeA))); got != splitroute.Pass {
			t.Fatalf("unconfigured endpoint %v: %v", endpoint, got)
		}
	}
}

func TestDNSListenReload(t *testing.T) {
	t.Parallel()
	from := netip.MustParseAddrPort("10.8.0.2:5353")
	old := netip.MustParseAddrPort("192.0.2.53:5353")
	next := netip.MustParseAddrPort("192.0.2.53:5354")
	policy := splitroute.Settings{DNS: splitroute.DNSReal, DNSListen: []netip.AddrPort{old}}
	h := newHarness(t, policy, nil)
	policy.DNSListen[0] = netip.AddrPortFrom(next.Addr(), 0)
	if err := h.m.SetPolicy(policy); !errors.Is(err, splitroute.ErrInvalid) || h.m.Settings().DNSEndpoints()[0] != old {
		t.Fatalf("invalid reload: %v, policy %v", err, h.m.Settings().DNSEndpoints())
	}
	policy.DNSListen[0] = next
	if err := h.m.SetPolicy(policy); err != nil {
		t.Fatal(err)
	}
	policy.DNSListen[0] = old
	q := dnsQuery(directName, dnsx.TypeA)
	if got, _ := h.a.Outbound(pkt.UDPPacket(from, old, q)); got != splitroute.Pass {
		t.Fatalf("removed endpoint verdict = %v", got)
	}
	h.askEndpoint(t, from, next, q)
	policy.DNS = splitroute.DNSOff
	policy.DNSListen[0] = next
	if err := h.m.SetPolicy(policy); err != nil {
		t.Fatal(err)
	}
	if len(h.a.Plan().DNS) != 0 || len(h.a.Plan().Extra) != 0 || len(h.m.Settings().DNSEndpoints()) != 0 {
		t.Fatalf("DNSOff plan = %+v, endpoints = %v", h.a.Plan(), h.m.Settings().DNSEndpoints())
	}
	if got, _ := h.a.Outbound(pkt.UDPPacket(from, next, q)); got != splitroute.Pass {
		t.Fatalf("DNSOff endpoint verdict = %v", got)
	}
}

func TestPolicyDiagnostics(t *testing.T) {
	t.Parallel()
	const geoRule = "GEOSITE,missing,tunnel"
	settings := splitroute.Settings{DNS: splitroute.DNSReal, Rules: []string{"IP-CIDR,192.0.2.0/24,reject", geoRule}}
	m, err := splitroute.New(splitroute.Config{Policy: settings})
	if err != nil || m == nil {
		t.Fatalf("New = %p, %v", m, err)
	}
	checkCompiledRulesCopy(t, splitroute.CompiledRulesForTest(m))
	st := m.RuleStatus()
	if !st.NeedsGeoSite || st.NeedsGeoIP || !slices.Equal(st.Skipped, []string{geoRule}) {
		t.Fatalf("status = %+v", st)
	}
	st.Skipped[0] = "changed"
	if err := m.RefreshGeo(); err != nil || !slices.Equal(m.RuleStatus().Skipped, []string{geoRule}) {
		t.Fatalf("refresh: %v, %+v", err, m.RuleStatus())
	}
	if settings.Prefix() != splitroute.DefaultPool() || settings.DNSAddr() != splitroute.DefaultPool().Addr().Next() {
		t.Fatal("policy defaults")
	}
}

func checkCompiledRulesCopy(t *testing.T, compiled *splitroute.Rules) {
	t.Helper()
	if action, ok := compiled.IP(addr("192.0.2.42")); !ok || action != splitroute.Reject {
		t.Fatalf("IP rule = %v, %v", action, ok)
	}
	prefixes := compiled.Prefixes(splitroute.Reject)
	prefixes[0] = netip.Prefix{}
	if compiled.Prefixes(splitroute.Reject)[0] != pfx("192.0.2.0/24") {
		t.Fatal("modified the compiled rules")
	}
}

func TestLifecycleErrors(t *testing.T) {
	t.Parallel()
	settings := splitroute.Settings{DNS: splitroute.DNSReal}
	m, err := splitroute.New(splitroute.Config{Policy: settings})
	if err != nil {
		t.Fatal(err)
	}
	sc := lifecycle.New(t.Context(), lifecycle.CancelOnError())
	t.Cleanup(func() { sc.Close(nil); <-sc.Finished() })
	if err := m.Start(sc, splitroute.StartOptions{Choice: splitroute.Choice{Mode: splitroute.ChoiceOff, Port: officePort}}); !errors.Is(err, splitroute.ErrInvalid) {
		t.Fatalf("invalid choice: %v", err)
	}
	if err := m.Start(sc, splitroute.StartOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := m.Start(sc, splitroute.StartOptions{}); !errors.Is(err, splitroute.ErrStarted) {
		t.Fatalf("second start: %v", err)
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	if err := m.SetPolicy(settings); !errors.Is(err, splitroute.ErrClosed) {
		t.Fatalf("closed engine: %v", err)
	}
}

type failingCursor struct {
	memoryCursor
	loadErr error
	loads   int
}

func (s *failingCursor) LoadCursor(pool netip.Prefix) (netip.Addr, error) {
	s.loads++
	if s.loadErr != nil {
		return netip.Addr{}, s.loadErr
	}
	return s.memoryCursor.LoadCursor(pool)
}

func TestPolicyOnlyLoadsCursorForNewPool(t *testing.T) {
	t.Parallel()
	sc := lifecycle.New(t.Context(), lifecycle.CancelOnError())
	t.Cleanup(func() { sc.Close(nil); <-sc.Finished() })
	settings := splitroute.Settings{DNS: splitroute.DNSFakeIP}
	m, err := splitroute.New(splitroute.Config{Policy: settings})
	if err != nil {
		t.Fatal(err)
	}
	store := &failingCursor{}
	if err := m.Start(sc, splitroute.StartOptions{Cursor: store}); err != nil {
		t.Fatal(err)
	}
	settings.Global = true
	if err := m.SetPolicy(settings); err != nil || store.loads != 1 {
		t.Fatalf("unchanged cursor: %v, %d loads", err, store.loads)
	}
	store.loadErr = errStorageOffline
	settings.Pool = pfx("198.19.0.0/24")
	if err := m.SetPolicy(settings); !errors.Is(err, store.loadErr) || m.Settings().Prefix() != splitroute.DefaultPool() {
		t.Fatalf("failed pool activation: %v, policy %+v", err, m.Settings())
	}
}

func packetVerdict(v splitroute.Verdict, _ any) splitroute.Verdict { return v }
