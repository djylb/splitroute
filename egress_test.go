package splitroute

import (
	"context"
	"encoding/binary"
	"errors"
	"net/netip"
	"runtime"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/djylb/dnsx"
	"github.com/djylb/lifecycle"
	"github.com/djylb/timeshim"
	"github.com/djylb/tunx/pkt"
)

// fakeGuard records the exit guard's state; fail makes the next open or
// SetBlock fail.
type fakeGuard struct {
	mu    sync.Mutex
	open  bool
	block bool
	opens int
	sets  int
	fail  int
}

func (g *fakeGuard) fn(o GuardOptions) (Guard, error) {
	block := o.Block
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.open {
		panic("guard opened twice")
	}
	if g.fail > 0 {
		g.fail--
		return nil, errors.New("guard refused")
	}
	g.open, g.block = true, block
	g.opens++
	return fakeOpen{g}, nil
}

type fakeOpen struct{ g *fakeGuard }

func (o fakeOpen) SetBlock(opts GuardOptions) error {
	on := opts.Block
	o.g.mu.Lock()
	defer o.g.mu.Unlock()
	if o.g.fail > 0 {
		o.g.fail--
		return errors.New("kill switch refused")
	}
	o.g.block = on
	o.g.sets++
	return nil
}

func (o fakeOpen) Close() error { o.g.mu.Lock(); o.g.open = false; o.g.mu.Unlock(); return nil }

func (g *fakeGuard) state() (open, block bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.open, g.block
}

type exitEnd struct {
	i       *Attachment
	release func()
	inj     chan []byte
}

func addEnd(t *testing.T, m *Engine, sc *lifecycle.Scope, cred int64, name string, no6 bool) *exitEnd {
	t.Helper()
	e := &exitEnd{inj: make(chan []byte, 4)}
	resolve := func(context.Context, string) ([]netip.Addr, time.Duration, error) {
		if name == "denied" {
			return nil, 0, ErrRefused
		}
		return []netip.Addr{addr("203.0.113.7"), addr("2001:db8::7")}, time.Minute, nil
	}
	var err error
	e.i, err = m.Attach(sc, Port{ID: cred, Name: name, OnResolve: resolve, OnInject: func(b []byte) { e.inj <- b }})
	if err != nil {
		t.Fatal(err)
	}
	e.release = e.i.Close
	e.verify(!no6)
	return e
}

func (e *exitEnd) verify(v6 bool) {
	generation := e.i.Plan().Generation
	e.i.Ack(IPv4, RouteReceipt{Generation: generation, Ready: true})
	if v6 {
		e.i.Ack(IPv6, RouteReceipt{Generation: generation, Ready: true})
	}
}

func (e *exitEnd) next(t *testing.T) []byte {
	t.Helper()
	select {
	case b := <-e.inj:
		return b
	case <-time.After(5 * time.Second):
		t.Fatal("nothing injected")
	}
	return nil
}

func TestExitFamilyWithdrawnDuringResolution(t *testing.T) {
	clk := timeshim.NewFake(time.Unix(1000, 0))
	m, err := New(Config{Clock: clk, OnGuard: new(fakeGuard).fn})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	sc := lifecycle.New(t.Context(), lifecycle.CancelOnError())
	defer func() { sc.Close(nil); <-sc.Finished() }()
	if err := m.Start(sc, StartOptions{}); err != nil {
		t.Fatal(err)
	}
	e := &exitEnd{inj: make(chan []byte, 1)}
	e.i, err = m.Attach(sc, Port{
		ID: 1, Name: "office",
		OnResolve: func(context.Context, string) ([]netip.Addr, time.Duration, error) {
			e.i.Ack(IPv6, RouteReceipt{})
			return []netip.Addr{addr("2001:db8::7")}, time.Minute, nil
		},
		OnInject: func(b []byte) { e.inj <- b },
	})
	if err != nil {
		t.Fatal(err)
	}
	e.release = e.i.Close
	t.Cleanup(e.release)
	if _, err := m.SetEgress(EgressOptions{Choice: Choice{Mode: ChoiceUse, Port: "office"}, ValidateOnly: false}); err != nil {
		t.Fatal(err)
	}
	e.verify(true)
	if e.i.Outbound(query("example.com", dnsx.TypeAAAA)) != Drop {
		t.Fatal("DNS query escaped")
	}
	_, _, reply, valid := pkt.UDPPayload(e.next(t))
	if !valid {
		t.Fatal("expected a UDP DNS response")
	}
	if code, ips, ok := dnsAnswers(reply); !ok || code != dnsx.RCodeOK || len(ips) != 0 {
		t.Fatalf("late AAAA answer %v %v", ips, code)
	}
	list := m.Exits()
	if len(list.Items) != 1 || !list.Items[0].IPv4 || list.Items[0].IPv6 || list.State != ExitUp {
		t.Fatalf("exit after IPv6 withdrawal: %+v", list)
	}
}

//	using an exit binds the interception to that access end
//
// in global mode; the exit guard (DNS capture, kill switch) is up while
// an exit is in use, also while the exit is lost and from the start of
// the next run (the choice is kept); every DNS question to port 53 is
// answered from the exit side; IPv6 an IPv4-only exit cannot carry is
// answered unreachable; the kill switch can be turned off; exit.off
// removes the guard.
func TestExitRoutingAndDNS(t *testing.T) {
	g := &fakeGuard{}
	clk := timeshim.NewFake(time.Unix(1000, 0))
	m, err := New(Config{Clock: clk, OnGuard: g.fn})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := m.Close(); err != nil {
			t.Error(err)
		}
	}()
	sc := lifecycle.New(t.Context(), lifecycle.CancelOnError())
	defer func() { sc.Close(nil); <-sc.Finished() }()
	if err := m.Start(sc, StartOptions{}); err != nil {
		t.Fatal(err)
	}
	home := addEnd(t, m, sc, 1, "home", true)
	office := addEnd(t, m, sc, 2, "office", false)
	if x := m.Exits(); x.State != ExitOff || len(x.Items) != 2 {
		t.Fatalf("before: %+v", x)
	}
	if open, _ := g.state(); open {
		t.Fatal("guard without an exit")
	}
	if _, err := m.SetEgress(EgressOptions{Choice: Choice{Mode: ChoiceUse, Port: "nowhere"}, ValidateOnly: false}); err == nil || !errors.Is(err, ErrNoPort) {
		t.Fatalf("unknown exit: %v", err)
	}
	if _, err := m.SetEgress(EgressOptions{Choice: Choice{Mode: ChoiceUse, Port: "office"}, ValidateOnly: true}); err != nil || m.Exits().State != ExitOff {
		t.Fatalf("dry run applied: %v", err)
	}
	x, err := m.SetEgress(EgressOptions{Choice: Choice{Mode: ChoiceUse, Port: "office"}, ValidateOnly: false})
	office.verify(true)
	if err != nil || x.State != ExitLost || m.Exits().State != ExitUp || x.Use != "office" || x.From != "choice" || !x.KillSwitch {
		t.Fatalf("use: %+v %v", x, err)
	}
	if p := office.i.Plan(); !p.Global || home.i.Plan().Active() {
		t.Fatalf("plans: office %+v home %+v", p, home.i.Plan())
	}
	if open, block := g.state(); !open || !block {
		t.Fatal("guard with kill switch not up")
	}

	// DNS to any resolver (here one on the local network) is answered
	// from the exit side; the other end passes its packets untouched.
	q := pkt.UDPPacket(netip.MustParseAddrPort("10.8.0.2:5353"), netip.MustParseAddrPort("192.168.1.1:53"), dnsQuery("example.com", dnsx.TypeAAAA))
	if v := home.i.Outbound(append([]byte(nil), q...)); v != Pass {
		t.Fatal("the end not in use answered DNS")
	}
	if v := office.i.Outbound(q); v != Drop {
		t.Fatal("DNS left for the channel")
	}
	src, _, payload, ok := pkt.UDPPayload(office.next(t))
	response, err := dnsx.ParseResponse(payload, dnsx.Question{Name: "example.com", Type: dnsx.TypeAAAA, ID: 7})
	if !ok || err != nil || src.Addr() != addr("192.168.1.1") || response.RCode != dnsx.RCodeOK || len(response.Answers) != 1 {
		t.Fatalf("exit-side answer from %v: %+v, %v", src, response, err)
	}
	record := response.Answers[0]
	ip, valid := netip.AddrFromSlice(record.Data)
	if !valid || ip != addr("2001:db8::7") || record.Name != "example.com." || record.Type != dnsx.TypeAAAA || record.TTL != time.Minute {
		t.Fatalf("unexpected exit-side record: %+v", record)
	}

	// An IPv4-only exit: AAAA is empty and IPv6 is answered unreachable.
	if _, err := m.SetEgress(EgressOptions{Choice: Choice{Mode: ChoiceUse, Port: "home"}, ValidateOnly: false}); err != nil || !home.i.Plan().Global || office.i.Plan().Active() {
		t.Fatalf("switch: %v", err)
	}
	if open, _ := g.state(); !open || g.opens != 1 {
		t.Fatalf("guard reopened on switch: %d", g.opens)
	}
	home.verify(false)
	v6 := tcp6(addr("fd00::2"), addr("2001:db8::99"))
	if v := home.i.Outbound(v6); v != Drop {
		t.Fatal("IPv6 sent to an IPv4-only exit")
	}
	u := home.next(t)
	if len(u) < 48 || u[6] != 58 || u[40] != 1 || u[41] != 0 || netip.AddrFrom16([16]byte(u[24:40])) != addr("fd00::2") {
		t.Fatalf("not an ICMPv6 unreachable to the sender: % x", u[:min(len(u), 48)])
	}
	if pkt.Checksum(u[40:], pkt.Pseudo6(netip.AddrFrom16([16]byte(u[8:24])), addr("fd00::2"), 58, len(u)-40)) != 0 {
		t.Fatal("ICMPv6 checksum")
	}
	if b := pkt.Unreachable(u); b != nil {
		t.Fatal("an ICMPv6 error answered with another")
	}

	// The exit is lost: still the exit in use, guard (kill switch) kept.
	home.release()
	if x := m.Exits(); x.State != ExitLost || x.Use != "home" {
		t.Fatalf("lost: %+v", x)
	}
	if open, block := g.state(); !open || !block {
		t.Fatal("kill switch dropped with the exit")
	}
	if office.i.Plan().Active() {
		t.Fatal("fell back to another end")
	}

	// A new run with the saved choice holds the kill switch from the start.
	g2 := &fakeGuard{}
	m2, err := New(Config{Clock: clk, OnGuard: g2.fn})
	if err != nil {
		t.Fatal(err)
	}
	if err := m2.Start(sc, StartOptions{Choice: Choice{Mode: ChoiceUse, Port: "home"}}); err != nil {
		t.Fatal(err)
	}
	if open, block := g2.state(); !open || !block || m2.Exits().State != ExitLost {
		t.Fatal("restart without the kill switch")
	}
	if err := m2.Close(); err != nil {
		t.Fatal(err)
	}
	if open, _ := g2.state(); open {
		t.Fatal("guard outlives Close")
	}

	// kill_switch false: the guard keeps the DNS capture only.
	if err := m.SetPolicy(Settings{NoKillSwitch: true}); err != nil {
		t.Fatal(err)
	}
	if open, block := g.state(); !open || block || m.Exits().KillSwitch || g.opens != 1 || g.sets != 1 {
		t.Fatalf("kill switch not turned off in place: opens %d sets %d", g.opens, g.sets)
	}

	// exit.off: no exit, no guard, also over intercept.exit.
	if err := m.SetPolicy(Settings{Exit: "office"}); err != nil {
		t.Fatal(err)
	}
	if x := m.Exits(); x.Use != "home" {
		t.Fatalf("the choice must override intercept.exit: %+v", x)
	}
	if x, err := m.SetEgress(EgressOptions{Choice: Choice{Mode: ChoiceOff}}); err != nil || x.State != ExitOff || x.Use != "" {
		t.Fatalf("off: %+v", x)
	}
	if open, _ := g.state(); open || office.i.Plan().Global {
		t.Fatal("exit.off left the guard or global mode")
	}
}

// Exit use needs the guard: without one (a platform with none) it is
// refused rather than run without DNS capture and kill switch.
func TestExitNeedsGuard(t *testing.T) {
	m, err := New(Config{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.SetEgress(EgressOptions{Choice: Choice{Mode: ChoiceUse, Port: "x"}, ValidateOnly: false}); err == nil || !errors.Is(err, ErrNoGuard) {
		t.Fatalf("%v", err)
	}
}

// tcp6 is a TCP SYN from src to dst port 443.
func tcp6(src, dst netip.Addr) []byte {
	seg := make([]byte, 20)
	binary.BigEndian.PutUint16(seg[0:], 40000)
	binary.BigEndian.PutUint16(seg[2:], 443)
	seg[12], seg[13] = 5<<4, 0x02
	return pkt.IPv6Packet(src, dst, 6, seg)
}

//	before Start (the instance lock) nothing is installed,
//
// also with a saved exit choice; a claim held elsewhere leaves the module
// without host effects and reports the exit unguarded; Start takes the
// claim before the guard opens and Close releases both.
func TestContractGuardAfterClaim(t *testing.T) {
	sc := lifecycle.New(t.Context(), lifecycle.CancelOnError())
	defer func() { sc.Close(nil); <-sc.Finished() }()
	clk := timeshim.NewFake(time.Unix(1000, 0))
	choice := Choice{Mode: ChoiceUse, Port: "office"}
	var order []string
	g := &fakeGuard{}
	guard := func(o GuardOptions) (Guard, error) { order = append(order, "guard"); return g.fn(o) }
	claimed := false
	claim := func() (func(), error) {
		order = append(order, "claim")
		claimed = true
		return func() { claimed = false }, nil
	}
	m, err := New(Config{Clock: clk, OnGuard: guard, OnClaim: claim})
	if err != nil {
		t.Fatal(err)
	}
	e := addEnd(t, m, sc, 2, "office", false)
	if open, _ := g.state(); open || len(order) != 0 || e.i.Plan().Active() {
		t.Fatalf("host effects before Start: %v", order)
	}
	if x := m.Exits(); x.State != ExitOff {
		t.Fatalf("before Start: %+v", x)
	}
	if err := m.Start(sc, StartOptions{Choice: choice}); err != nil {
		t.Fatal(err)
	}
	e.verify(true)
	if len(order) != 2 || order[0] != "claim" || order[1] != "guard" || !e.i.Plan().Global || m.Exits().State != ExitUp {
		t.Fatalf("order %v state %+v", order, m.Exits())
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	if open, _ := g.state(); open || claimed {
		t.Fatal("Close left the guard or the claim")
	}

	held := func() (func(), error) { return nil, errors.New("held by another running instance") }
	g2 := &fakeGuard{}
	m2, err := New(Config{Clock: clk, OnGuard: g2.fn, OnClaim: held})
	if err != nil {
		t.Fatal(err)
	}
	e2 := addEnd(t, m2, sc, 2, "office", false)
	if err := m2.Start(sc, StartOptions{Choice: choice}); err == nil {
		t.Fatal("a held claim started")
	}
	if open, _ := g2.state(); open || e2.i.Plan().Active() {
		t.Fatal("host effects without the claim")
	}
	if x := m2.Exits(); x.State != ExitUnguarded || x.Guard == nil {
		t.Fatalf("held claim: %+v", x)
	}
}

//	a guard that fails to install reports unguarded with the
//
// failure and is retried with backoff; a failed kill switch change keeps
// the open guard as it was (DNS capture in place) and reports it.
func TestContractGuardFailureVisible(t *testing.T) {
	sc := lifecycle.New(t.Context(), lifecycle.CancelOnError())
	defer func() { sc.Close(nil); <-sc.Finished() }()
	clk := timeshim.NewFake(time.Unix(1000, 0))
	g := &fakeGuard{fail: 2}
	m, err := New(Config{Clock: clk, OnGuard: g.fn})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := m.Close(); err != nil {
			t.Error(err)
		}
	}()
	e := addEnd(t, m, sc, 2, "office", false)
	if err := m.Start(sc, StartOptions{Choice: Choice{Mode: ChoiceUse, Port: "office"}}); err != nil {
		t.Fatal(err)
	}
	e.verify(true)
	if x := m.Exits(); x.State != ExitUnguarded || x.Guard == nil {
		t.Fatalf("failed install shown as %+v", x)
	}
	advanceRetry := func(d time.Duration) {
		t.Helper()
		deadline := clk.Now().Add(d)
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		if err := clk.WaitDeadline(ctx, deadline); err != nil {
			t.Fatalf("retry after %s: deadlines %v", d, clk.Deadlines())
		}
		clk.AdvanceTo(deadline)
	}
	advanceRetry(time.Second)
	advanceRetry(2 * time.Second)
	waitUntil(t, func() bool { return m.Exits().State == ExitUp })
	g.mu.Lock()
	g.fail = 1
	g.mu.Unlock()
	if err := m.SetPolicy(Settings{NoKillSwitch: true}); err != nil {
		t.Fatal(err)
	}
	if open, block := g.state(); !open || !block {
		t.Fatal("a failed change dropped the guard")
	}
	if x := m.Exits(); x.State != ExitUnguarded || !x.KillSwitch || x.Guard == nil {
		t.Fatalf("failed change shown as %+v", x)
	}
	advanceRetry(time.Second)
	waitUntil(t, func() bool { _, b := g.state(); return !b && m.Exits().State == ExitUp })
}

func waitUntil(t *testing.T, f func() bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	for !f() {
		if ctx.Err() != nil {
			t.Fatal("condition not reached")
		}
		runtime.Gosched()
	}
}

func TestReadbackSurvivesUnrelatedPlanChanges(t *testing.T) {
	clk := timeshim.NewFake(time.Unix(1000, 0))
	sc := lifecycle.New(t.Context(), lifecycle.CancelOnError())
	t.Cleanup(func() { sc.Close(nil); <-sc.Finished() })
	cfg := Config{Clock: clk, Policy: Settings{Exit: "office", DNS: DNSReal}, OnGuard: new(fakeGuard).fn}
	m, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Start(sc, StartOptions{}); err != nil {
		t.Fatal(err)
	}
	port := addEnd(t, m, sc, 1, "office", false)
	original := port.i.Plan().Generation
	v6 := tcp6(addr("fd00::2"), addr("2001:db8::99"))
	if port.i.Outbound(v6) != Pass {
		t.Fatal("verified IPv6 was blocked")
	}

	// A new IPv4 host requires readback for its own DNS answer. It does
	// not invalidate either family's already verified base routes.
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	m.mu.Lock()
	epoch := m.epoch
	m.mu.Unlock()
	host := addr("192.0.2.81")
	got := make(chan []netip.Addr, 1)
	if err := sc.Go("test.route", func(context.Context) error {
		routes, _ := port.i.routeHosts([]netip.Addr{host}, epoch)
		got <- routes
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := clk.WaitPending(ctx, 2); err != nil {
		t.Fatal(err)
	}
	updated := port.i.Plan().Generation
	if updated <= original || port.i.Outbound(v6) != Pass || m.Exits().State != ExitUp {
		t.Fatalf("host route invalidated existing routes at generation %d", updated)
	}
	port.i.advance(updated)
	select {
	case routes := <-got:
		if len(routes) != 0 {
			t.Fatalf("returned unverified host routes %v", routes)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	port.i.Ack(IPv4, RouteReceipt{Generation: updated})
	if routes, _ := port.i.routeHosts([]netip.Addr{host}, epoch); !slices.Equal(routes, []netip.Addr{host}) {
		t.Fatalf("verified host route missing: %v", routes)
	}
	port.i.Ack(IPv4, RouteReceipt{Generation: original})
	if routes, _ := port.i.routeHosts([]netip.Addr{host}, epoch); len(routes) != 1 {
		t.Fatal("stale acknowledgement replaced newer readback")
	}
	port.i.Ack(IPv4, RouteReceipt{})
	port.i.Ack(IPv4, RouteReceipt{Generation: original})
	if state := m.Exits().Items[0]; state.IPv4 || !state.IPv6 {
		t.Fatalf("a stale readback revived the withdrawn family: %+v", state)
	}
	port.i.Ack(IPv4, RouteReceipt{Generation: updated})
	cfg.Policy.Exclude = []netip.Prefix{pfx("192.0.2.52/32")}
	if err := m.SetPolicy(cfg.Policy); err != nil {
		t.Fatal(err)
	}
	if state := m.Exits().Items[0]; state.IPv4 || !state.IPv6 || port.i.Outbound(v6) != Pass {
		t.Fatalf("IPv4 policy change affected the wrong receipts: %+v", state)
	}
	port.i.Ack(IPv6, RouteReceipt{})
	if port.i.Outbound(v6) != Drop {
		t.Fatal("IPv6 route survived withdrawal")
	}
}
