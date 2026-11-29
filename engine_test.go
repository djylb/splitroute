package splitroute

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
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
)

var (
	pfx  = netip.MustParsePrefix
	addr = netip.MustParseAddr
)

// Rules: first hit from the top for names; IP rules become
// ranges with the ones an earlier rule covers left out; MATCH decides the
// rest and must be last; unknown types are refused; GEOIP/GEOSITE without
// geodata are skipped (GEOIP,PRIVATE is ranges).
func TestRules(t *testing.T) {
	rs, err := Compile(RulesConfig{Rules: []string{
		"DOMAIN,exact.corp.lan,direct",
		"DOMAIN-SUFFIX,corp.lan,tunnel",
		"DOMAIN-KEYWORD,ads,reject",
		"GEOSITE,cn,direct",
		"IP-CIDR,10.1.0.0/16,direct",
		"IP-CIDR,10.0.0.0/8,tunnel",
		"IP-CIDR,10.1.2.0/24,tunnel", // shadowed by 10.1.0.0/16
		"IP-CIDR,fd00::/8,reject",
		"GEOIP,CN,direct",
		"GEOIP,PRIVATE,direct",
		"MATCH,tunnel",
	}})
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]Action{"exact.corp.lan": Direct, "a.corp.lan": Tunnel, "corp.lan": Tunnel,
		"xads.example": Reject, "example.com": Tunnel} {
		if a, ok := rs.Name(name); !ok || a != want {
			t.Errorf("%s: %v %v, want %v", name, a, ok, want)
		}
	}
	if !slices.Equal(rs.Prefixes(Tunnel), []netip.Prefix{pfx("10.0.0.0/8")}) || !slices.Contains(rs.Prefixes(Direct), pfx("10.1.0.0/16")) ||
		!slices.Equal(rs.Prefixes(Reject), []netip.Prefix{pfx("fd00::/8")}) || !slices.Contains(rs.Prefixes(Direct), pfx("192.168.0.0/16")) ||
		slices.Contains(rs.Prefixes(Direct), pfx("10.0.0.0/8")) {
		t.Fatalf("ranges: tunnel %v direct %v reject %v", rs.Prefixes(Tunnel), rs.Prefixes(Direct), rs.Prefixes(Reject))
	}
	if !slices.Equal(rs.Status().Skipped, []string{"GEOSITE,cn,direct", "GEOIP,CN,direct"}) {
		t.Fatalf("skipped %v", rs.Status().Skipped)
	}
	none, _ := Compile(RulesConfig{Rules: []string{"DOMAIN-SUFFIX,corp.lan,tunnel"}})
	if _, ok := none.Name("example.com"); ok {
		t.Fatal("no MATCH decides nothing")
	}
	for _, bad := range []string{"IP-CIDR6,::/0,direct", "DOMAIN,a.b,proxy", "IP-CIDR,x,direct", "MATCH,tunnel\nx"} {
		if _, err := Compile(RulesConfig{Rules: []string{bad}}); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if _, err := Compile(RulesConfig{Rules: []string{"MATCH,direct", "DOMAIN,a.b,tunnel"}}); err == nil {
		t.Error("rule after MATCH accepted")
	}
	if err := (Settings{Rules: []string{"DOMAIN,a.b,tunnel"}}).Validate(); err == nil {
		t.Error("name rule without dns accepted")
	}
}

// The fake-ip pool: a name keeps its address; when the pool is full the
// least recently used mapping idle for fakeReuse is reused, never one in
// use; the DNS address and the broadcast address are never handed out.
func TestFakePoolLifetime(t *testing.T) {
	p := newFakePool(pfx("198.18.0.0/29")) // .1 DNS, .2–.6 fake, .7 broadcast
	now := time.Unix(1000, 0)
	var got []netip.Addr
	for i := range 5 {
		e := p.lookup(fmt.Sprintf("%c.x", 'a'+i), now)
		if e == nil {
			t.Fatalf("name %d: pool exhausted early", i)
		}
		got = append(got, e.addr)
	}
	if got[0] != addr("198.18.0.2") || got[4] != addr("198.18.0.6") {
		t.Fatalf("addresses %v", got)
	}
	if first := p.lookup("a.x", now); first == nil || first.addr != got[0] {
		t.Fatal("a name changed its address")
	}
	if p.lookup("f.x", now.Add(fakeReuse-time.Second)) != nil {
		t.Fatal("a mapping in use was reused")
	}
	later := now.Add(fakeReuse)
	p.get(got[1], later) // b.x is used by a flow: kept
	e := p.lookup("f.x", later)
	if f := p.get(got[2], later); e == nil || e.addr != got[2] || p.byName["c.x"] != nil || f == nil || f.name != "f.x" {
		t.Fatalf("reuse took %v", e)
	}
	if p.byName["b.x"] == nil || p.size() != 5 {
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
func dnsAnswers(b []byte) (rc dnsx.RCode, out []netip.Addr, ok bool) {
	if len(b) < dnsx.HeaderLen || binary.BigEndian.Uint16(b) != 7 || b[2]&0x80 == 0 {
		return 0, nil, false
	}
	rc, an := dnsx.RCode(b[3]&0xf), int(binary.BigEndian.Uint16(b[6:]))
	off := dnsx.HeaderLen
	if binary.BigEndian.Uint16(b[4:]) == 1 {
		for off < len(b) && b[off] != 0 {
			off += 1 + int(b[off])
		}
		off += 5
	}
	for range an {
		if off+12 > len(b) {
			return rc, out, false
		}
		typ, n := dnsx.Type(binary.BigEndian.Uint16(b[off+2:])), int(binary.BigEndian.Uint16(b[off+10:]))
		rd := b[off+12 : off+12+n]
		switch {
		case typ == dnsx.TypeA && n == 4:
			out = append(out, netip.AddrFrom4([4]byte(rd)))
		case typ == dnsx.TypeAAAA && n == 16:
			out = append(out, netip.AddrFrom16([16]byte(rd)))
		}
		off += 12 + n
	}
	return rc, out, true
}

// query is the IP packet of a DNS question from 10.8.0.2:5353 to the DNS
// address.
func query(name string, typ dnsx.Type) []byte {
	return pkt.UDPPacket(netip.MustParseAddrPort("10.8.0.2:5353"), netip.MustParseAddrPort("198.18.0.1:53"), dnsQuery(name, typ))
}

type harness struct {
	m           *Engine
	a           *Attachment
	inj         chan []byte
	asked       chan string
	routes      chan Plan
	unverified6 atomic.Bool // inject failed readback after a plan change
}

func newHarness(t *testing.T, s Settings) *harness {
	t.Helper()
	clk := timeshim.NewFake(time.Unix(1000, 0))
	local := func(_ context.Context, name string) ([]netip.Addr, time.Duration, error) {
		switch name {
		case "direct.example":
			return []netip.Addr{addr("192.0.2.1"), addr("2001:db8::1")}, 0, nil
		case "db.corp.lan":
			return []netip.Addr{addr("10.7.0.9")}, 0, nil
		}
		return nil, 0, &net.DNSError{IsNotFound: true}
	}
	m, err := New(Config{Clock: clk, Policy: s, OnLocal: local})
	if err != nil {
		t.Fatal(err)
	}
	h := &harness{m: m, inj: make(chan []byte, 8), asked: make(chan string, 8), routes: make(chan Plan, 8)}
	resolve := func(_ context.Context, name string) ([]netip.Addr, time.Duration, error) {
		h.asked <- name
		switch name {
		case "db.corp.lan":
			return []netip.Addr{addr("2001:db8::9"), addr("10.1.2.3")}, time.Minute, nil
		case "secret.corp.lan":
			return nil, 0, ErrRefused
		}
		return nil, 0, errors.New("unknown name")
	}
	sc := lifecycle.New(t.Context(), lifecycle.CancelOnError())
	if err := m.Start(sc, StartOptions{}); err != nil {
		t.Fatal(err)
	}
	h.a, err = m.Attach(sc, Port{ID: 1, Name: "office", OnResolve: resolve, OnInject: func(b []byte) { h.inj <- b }})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.a.Watch(ctx, func() {
			plan := h.a.Plan()
			h.a.Ack(IPv4, RouteReceipt{Generation: plan.Generation})
			v6 := RouteReceipt{Generation: plan.Generation}
			if h.unverified6.Load() {
				v6 = RouteReceipt{Err: errors.New("readback failed")}
			}
			h.a.Ack(IPv6, v6)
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
	if v := h.a.Outbound(query(name, typ)); v != Drop {
		t.Fatal("DNS question passed to the channel")
	}
	var b []byte
	select {
	case b = <-h.inj:
	case <-time.After(5 * time.Second):
		t.Fatal("no answer")
	}
	src, dst, payload, ok := pkt.UDPPayload(b)
	if !ok || src != netip.MustParseAddrPort("198.18.0.1:53") || dst != netip.MustParseAddrPort("10.8.0.2:5353") {
		t.Fatalf("answer from %v to %v", src, dst)
	}
	checkSums(t, b)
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
	ps := uint32(binary.BigEndian.Uint16(pkt[12:])) + uint32(binary.BigEndian.Uint16(pkt[14:])) +
		uint32(binary.BigEndian.Uint16(pkt[16:])) + uint32(binary.BigEndian.Uint16(pkt[18:])) + uint32(pkt[9]) + uint32(len(l4))
	if sum(l4, ps) != 0xffff {
		t.Fatal("transport checksum")
	}
}

// tcp is a TCP SYN from src to dst with a valid checksum.
func tcp(src, dst netip.AddrPort) []byte {
	seg := make([]byte, 20)
	binary.BigEndian.PutUint16(seg[0:], src.Port())
	binary.BigEndian.PutUint16(seg[2:], dst.Port())
	seg[12], seg[13] = 5<<4, 0x02
	p := pkt.UDPPacket(src, dst, nil)[:20] // an IPv4 header to fill in
	p = append(p[:20:20], seg...)
	p[9] = 6
	binary.BigEndian.PutUint16(p[2:], uint16(len(p)))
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
	h := newHarness(t, Settings{DNS: DNSFakeIP, Include: []netip.Prefix{pfx("10.50.0.0/16")},
		Rules: []string{"DOMAIN-SUFFIX,corp.lan,tunnel", "DOMAIN-KEYWORD,ads,reject", "MATCH,direct"}})
	if p := h.a.Plan(); !slices.Contains(p.Extra, DefaultPool) || !slices.Contains(p.Include, pfx("10.50.0.0/16")) {
		t.Fatalf("plan %+v", p)
	}
	rc, as := h.ask(t, "DB.corp.lan", dnsx.TypeA)
	if rc != dnsx.RCodeOK || len(as) != 1 || as[0] != addr("198.18.0.2") || <-h.asked != "db.corp.lan" {
		t.Fatalf("tunnel name: %v %v", rc, as)
	}
	if rc, as := h.ask(t, "db.corp.lan", dnsx.TypeA); rc != 0 || as[0] != addr("198.18.0.2") || len(h.asked) != 0 {
		t.Fatalf("second answer re-resolved or changed: %v %v", rc, as)
	}
	if rc, as := h.ask(t, "db.corp.lan", dnsx.TypeAAAA); rc != 0 || len(as) != 0 {
		t.Fatalf("AAAA of a tunnel name: %v %v", rc, as)
	}
	if rc, _ := h.ask(t, "x.ads.example", dnsx.TypeA); rc != dnsx.RCodeNXDomain {
		t.Fatalf("reject: %v", rc)
	}
	if rc, as := h.ask(t, "direct.example", dnsx.TypeAAAA); rc != 0 || !slices.Equal(as, []netip.Addr{addr("2001:db8::1")}) {
		t.Fatalf("direct: %v %v", rc, as)
	}
	if rc, _ := h.ask(t, "secret.corp.lan", dnsx.TypeA); rc != dnsx.RCodeRefused {
		t.Fatalf("scope denied: %v", rc)
	}
	<-h.asked
	local := netip.MustParseAddrPort("10.8.0.2:40000")
	syn := tcp(local, netip.MustParseAddrPort("198.18.0.2:443"))
	if h.a.Outbound(syn) != Pass {
		t.Fatal("flow to the fake address dropped")
	}
	if f, _ := pkt.FlowOf(syn); f.Dst != netip.MustParseAddrPort("10.1.2.3:443") {
		t.Fatalf("translated to %v", f.Dst)
	}
	checkSums(t, syn)
	reply := tcp(netip.MustParseAddrPort("10.1.2.3:443"), local)
	h.a.Inbound(reply)
	if f, _ := pkt.FlowOf(reply); f.Src != netip.MustParseAddrPort("198.18.0.2:443") {
		t.Fatalf("reply from %v", f.Src)
	}
	checkSums(t, reply)
	if h.a.Outbound(tcp(local, netip.MustParseAddrPort("198.18.0.77:443"))) != Drop {
		t.Fatal("unmapped fake address left")
	}
	other := tcp(local, netip.MustParseAddrPort("10.50.1.1:80"))
	if h.a.Outbound(other) != Pass {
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
	h := newHarness(t, Settings{DNS: DNSReal, Rules: []string{"DOMAIN-SUFFIX,corp.lan,tunnel", "IP-CIDR,10.9.0.0/16,reject"}})
	rc, as := h.ask(t, "db.corp.lan", dnsx.TypeA)
	if rc != 0 || !slices.Equal(as, []netip.Addr{addr("10.7.0.9")}) {
		t.Fatalf("answer %v %v", rc, as)
	}
	p := <-h.routes // installed before the answer was sent
	if !slices.Contains(p.Extra, pfx("10.7.0.9/32")) || !slices.Contains(p.Extra, pfx("198.18.0.1/32")) || !slices.Contains(p.Include, pfx("10.9.0.0/16")) {
		t.Fatalf("plan %+v", p)
	}
	if h.a.Outbound(tcp(netip.MustParseAddrPort("10.8.0.2:1"), netip.MustParseAddrPort("10.9.1.1:80"))) != Drop {
		t.Fatal("reject range passed")
	}
	clk := h.m.clock.(*timeshim.Fake)
	if err := clk.WaitPending(t.Context(), 1); err != nil {
		t.Fatal(err)
	}
	clk.Advance(hostLife + sweepEvery)
	if p := <-h.routes; slices.Contains(p.Extra, pfx("10.7.0.9/32")) {
		t.Fatal("host route kept past its life")
	}
	if err := h.m.SetPolicy(Settings{Global: true, Exclude: []netip.Prefix{pfx("192.0.2.0/24")}}); err != nil {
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
	h := newHarness(t, Settings{DNS: DNSReal, Rules: []string{"MATCH,tunnel"}})
	h.unverified6.Store(true)
	for range 2 {
		if code, addrs := h.ask(t, "direct.example", dnsx.TypeAAAA); code != dnsx.RCodeOK || len(addrs) != 0 {
			t.Fatalf("unverified IPv6 route answered %v, %v", addrs, code)
		}
	}
	if code, addrs := h.ask(t, "direct.example", dnsx.TypeA); code != dnsx.RCodeOK || !slices.Equal(addrs, []netip.Addr{addr("192.0.2.1")}) {
		t.Fatalf("working IPv4 route answered %v, %v", addrs, code)
	}
	h.unverified6.Store(false)
	h.a.Ack(IPv6, RouteReceipt{Generation: h.a.Plan().Generation})
	if code, addrs := h.ask(t, "direct.example", dnsx.TypeAAAA); code != dnsx.RCodeOK || !slices.Equal(addrs, []netip.Addr{addr("2001:db8::1")}) {
		t.Fatalf("verified IPv6 route answered %v, %v", addrs, code)
	}
}

// One access end is intercepted at a time: the others get an empty plan
// until the first is released.
func TestDNSProtocolQueryNotImplemented(t *testing.T) {
	h := newHarness(t, Settings{DNS: DNSReal, Rules: []string{"MATCH,direct"}})
	const axfr dnsx.Type = 252
	if code, answers := h.ask(t, "direct.example", axfr); code != dnsx.RCodeNotImp || len(answers) != 0 {
		t.Fatalf("AXFR: code %v, answers %v", code, answers)
	}
}

func TestOneAccessEnd(t *testing.T) {
	m, err := New(Config{Policy: Settings{Global: true}})
	if err != nil {
		t.Fatal(err)
	}
	sc := lifecycle.New(t.Context(), lifecycle.CancelOnError())
	defer func() { sc.Close(nil); <-sc.Finished() }()
	if err := m.Start(sc, StartOptions{}); err != nil {
		t.Fatal(err)
	}
	a, err := m.Attach(sc, Port{ID: 1})
	if err != nil {
		t.Fatal(err)
	}
	if a == nil || !a.Plan().Global {
		t.Fatal("first end not intercepted")
	}
	b, err := m.Attach(sc, Port{ID: 2})
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if b.Plan().Active() {
		t.Fatal("second end intercepted too")
	}
	a.Close()
	if !b.Plan().Global {
		t.Fatal("released end not handed on")
	}
}

// the private names resolver is asked first (its names and the
// NXDOMAIN of its suffix); other names go on to the rules.
func TestNamesAskedFirst(t *testing.T) {
	h := newHarness(t, Settings{DNS: DNSReal, Include: []netip.Prefix{pfx("10.50.0.0/16")}, Rules: []string{"MATCH,direct"}})
	h.m.names = func(q []byte) ([]byte, bool) {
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
	if rc, as := h.ask(t, "web.private.test", dnsx.TypeA); rc != dnsx.RCodeOK || len(as) != 1 || as[0] != addr("127.100.0.7") {
		t.Fatalf("name: %v %v", rc, as)
	}
	if rc, _ := h.ask(t, "gone.private.test", dnsx.TypeA); rc != dnsx.RCodeNXDomain {
		t.Fatalf("NX: %v", rc)
	}
	if rc, as := h.ask(t, "direct.example", dnsx.TypeA); rc != dnsx.RCodeOK || len(as) != 1 || as[0] != addr("192.0.2.1") {
		t.Fatalf("other names: %v %v", rc, as)
	}
}

// the fake-ip cursor is saved ahead of the addresses handed out; a
// restart with the same pool continues past every address the last run
// may have handed out, so applications that still cache one never reach
// another name through it.
func TestFakeCursorSurvivesRestart(t *testing.T) {
	sc := lifecycle.New(t.Context(), lifecycle.CancelOnError())
	defer func() { sc.Close(nil); <-sc.Finished() }()
	st := new(memoryCursor)
	clk := timeshim.NewFake(time.Unix(1000, 0))
	run := func() *Engine {
		m, err := New(Config{Clock: clk, Policy: Settings{DNS: DNSFakeIP}})
		if err != nil {
			t.Fatal(err)
		}
		if err := m.Start(sc, StartOptions{Cursor: st}); err != nil {
			t.Fatal(err)
		}
		return m
	}
	m := run()
	var last netip.Addr
	for i := range fakeReserve {
		m.mu.Lock()
		p := m.pool
		e := p.lookup(fmt.Sprintf("n%d.example", i), clk.Now())
		want := p.want
		m.mu.Unlock()
		if e == nil {
			t.Fatalf("fake IP allocation %d failed", i)
		}
		last = e.addr
		if want.IsValid() {
			m.saveFake(p, want)
		}
	}
	m2 := run()
	m2.mu.Lock()
	e := m2.pool.lookup("again.example", clk.Now())
	m2.mu.Unlock()
	if e == nil {
		t.Fatal("fake IP allocation after restart failed")
	}
	if !last.Less(e.addr) {
		t.Fatalf("restart handed out %v, at or before %v of the last run", e.addr, last)
	}
}

type memoryCursor struct{ mark netip.Addr }

func (s *memoryCursor) LoadCursor(netip.Prefix) (netip.Addr, error)   { return s.mark, nil }
func (s *memoryCursor) SaveCursor(_ netip.Prefix, a netip.Addr) error { s.mark = a; return nil }

func TestPolicyDiagnosticsAndLifecycleErrors(t *testing.T) {
	err := (Settings{DNS: 100, Include: []netip.Prefix{{}}, Pool: pfx("::/64"),
		Rules: []string{"unknown", "ALSO-UNKNOWN"}}).Validate()
	var invalid Errors
	if !errors.As(err, &invalid) || !errors.Is(err, ErrInvalid) || len(invalid) != 5 {
		t.Fatalf("validation errors = %v", err)
	}
	rule, err := ParseRule("IP-CIDR,192.0.2.1/24,reject")
	if err != nil || rule.Action != Reject {
		t.Fatalf("rule = %+v, %v", rule, err)
	}
	const geoRule = "GEOSITE,missing,tunnel"
	settings := Settings{DNS: DNSReal, Rules: []string{"IP-CIDR,192.0.2.0/24,reject", geoRule}}
	m, err := New(Config{Policy: settings})
	if err != nil || m == nil {
		t.Fatalf("New = %p, %v", m, err)
	}
	if action, ok := m.rules.IP(addr("192.0.2.42")); !ok || action != Reject {
		t.Fatalf("IP rule = %v, %v", action, ok)
	}
	prefixes := m.rules.Prefixes(Reject)
	prefixes[0] = netip.Prefix{}
	if m.rules.Prefixes(Reject)[0] != pfx("192.0.2.0/24") {
		t.Fatal("modified the compiled rules")
	}
	st := m.RuleStatus()
	if !st.NeedsGeoSite || st.NeedsGeoIP || !slices.Equal(st.Skipped, []string{geoRule}) {
		t.Fatalf("status = %+v", st)
	}
	st.Skipped[0] = "changed"
	if err := m.RefreshGeo(); err != nil || !slices.Equal(m.RuleStatus().Skipped, []string{geoRule}) {
		t.Fatalf("refresh: %v, %+v", err, m.RuleStatus())
	}
	if settings.Prefix() != DefaultPool || settings.DNSAddr() != DefaultPool.Addr().Next() {
		t.Fatal("policy defaults")
	}
	sc := lifecycle.New(t.Context(), lifecycle.CancelOnError())
	t.Cleanup(func() { sc.Close(nil); <-sc.Finished() })
	if err := m.Start(sc, StartOptions{Choice: Choice{Mode: ChoiceOff, Port: "office"}}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("invalid choice: %v", err)
	}
	if err := m.Start(sc, StartOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := m.Start(sc, StartOptions{}); !errors.Is(err, ErrStarted) {
		t.Fatalf("second start: %v", err)
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	if err := m.SetPolicy(settings); !errors.Is(err, ErrClosed) {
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
	sc := lifecycle.New(t.Context(), lifecycle.CancelOnError())
	t.Cleanup(func() { sc.Close(nil); <-sc.Finished() })
	settings := Settings{DNS: DNSFakeIP}
	m, err := New(Config{Policy: settings})
	if err != nil {
		t.Fatal(err)
	}
	store := &failingCursor{}
	if err := m.Start(sc, StartOptions{Cursor: store}); err != nil {
		t.Fatal(err)
	}
	settings.Global = true
	if err := m.SetPolicy(settings); err != nil || store.loads != 1 {
		t.Fatalf("unchanged cursor: %v, %d loads", err, store.loads)
	}
	store.loadErr = errors.New("storage offline")
	settings.Pool = pfx("198.19.0.0/24")
	if err := m.SetPolicy(settings); !errors.Is(err, store.loadErr) || m.Settings().Prefix() != DefaultPool {
		t.Fatalf("failed pool activation: %v, policy %+v", err, m.Settings())
	}
}
