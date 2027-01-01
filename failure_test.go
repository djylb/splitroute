package splitroute_test

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/djylb/dnsx"
	"github.com/djylb/lifecycle"
	"github.com/djylb/tunx/pkt"

	"github.com/djylb/splitroute"
)

func TestDetachedDNSCannotInstallMapping(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	sc := lifecycle.New(ctx, lifecycle.CancelOnError())
	defer func() { sc.Close(nil); <-sc.Finished() }()
	m, err := splitroute.New(splitroute.Config{Policy: splitroute.Settings{DNS: splitroute.DNSFakeIP, Rules: []string{matchTunnelRule}}})
	if err != nil {
		t.Fatal(err)
	}
	if err = m.Start(sc, splitroute.StartOptions{}); err != nil {
		t.Fatal(err)
	}
	entered, complete := make(chan struct{}), make(chan struct{})
	injected := make(chan struct{}, 1)
	a, err := m.Attach(sc, splitroute.Port{
		Claims: splitroute.Claims{Suffix: []string{"late.example"}},
		OnResolve: func(ctx context.Context, _ string, _ any) ([]netip.Addr, time.Duration, error) {
			close(entered)
			select {
			case <-ctx.Done():
			case <-complete:
			}
			return []netip.Addr{addr("203.0.113.9")}, time.Minute, nil
		},
		OnInject: func([]byte) { injected <- struct{}{} },
	})
	if err != nil {
		t.Fatal(err)
	}
	a.Ack(splitroute.IPv4, splitroute.RouteReceipt{Generation: a.Plan().Generation})
	checkDetachDuringResolution(ctx, t, m, a, entered, complete, injected)
}

func TestInjectedMatcherOwnership(t *testing.T) {
	t.Parallel()
	matcher := hostMatcher{match: func(in splitroute.MatchInput) (splitroute.Decision, bool) {
		exit := officePort
		if in.Domain == "other.example" || in.Port == 8080 {
			exit = homePort
		}
		return splitroute.Decision{Action: splitroute.Tunnel, Exit: exit}, true
	}}
	m, err := splitroute.New(splitroute.Config{Policy: splitroute.Settings{DNS: splitroute.DNSFakeIP, Matcher: matcher}})
	if err != nil {
		t.Fatal(err)
	}
	sc := lifecycle.New(t.Context(), lifecycle.CancelOnError())
	t.Cleanup(func() { sc.Close(nil); <-sc.Finished() })
	if err := m.Start(sc, splitroute.StartOptions{}); err != nil {
		t.Fatal(err)
	}
	m.SetOrder([]string{officePort, homePort})
	first := addEnd(t, m, sc, 1, officePort, false)
	second := addEnd(t, m, sc, 2, officePort, false)
	other := addEnd(t, m, sc, 3, homePort, false)
	if second.i.Plan().Generation == 0 || other.i.Plan().Generation == 0 || second.i.Plan().Active() || other.i.Plan().Active() {
		t.Fatal("expected standby logical plans without shared policy routes")
	}
	other.i.Ack(splitroute.IPv4, splitroute.RouteReceipt{})
	if code, _ := askInjectedEnd(t, first, "other.example"); code != dnsx.RCodeRefused {
		t.Fatalf("DNS used a port without route readback: %v", code)
	}
	expected := addr("198.18.0.2")
	if code, ips := askInjectedEnd(t, first, databaseName); code != 0 || !slices.Equal(ips, []netip.Addr{expected}) {
		t.Fatalf("selected exit DNS: %v %v", code, ips)
	}
	checkInjectedWithdrawal(t, m, first, expected)
	first.release()
	checkInjectedReplacement(t, first, second, expected)
}

func checkInjectedWithdrawal(t *testing.T, m *splitroute.Engine, end *exitEnd, fake netip.Addr) {
	t.Helper()
	src := netip.MustParseAddrPort("10.8.0.2:40000")
	flow := func(port uint16) []byte { return tcp(src, netip.AddrPortFrom(fake, port)) }
	if packetVerdict(end.i.Outbound(flow(443))) != splitroute.Pass || packetVerdict(end.i.Outbound(flow(8080))) != splitroute.Drop {
		t.Fatal("flow was not bound to its requested exit")
	}
	old := end.i.Plan().Generation
	end.i.Ack(splitroute.IPv4, splitroute.RouteReceipt{})
	end.i.Ack(splitroute.IPv4, splitroute.RouteReceipt{Generation: old})
	if packetVerdict(end.i.Outbound(flow(443))) != splitroute.Drop {
		t.Fatal("old acknowledgement restored a revoked flow")
	}
	if code, _ := askInjectedEnd(t, end, databaseName); code != dnsx.RCodeRefused {
		t.Fatalf("DNS used a revoked exit: %v", code)
	}
	end.verify(true)
	if mapped, _ := splitroute.FakeMappingForTest(m, databaseName); mapped.IsValid() || packetVerdict(end.i.Outbound(flow(443))) != splitroute.Drop {
		t.Fatal("fresh receipt revived an old mapping")
	}
	if code, ips := askInjectedEnd(t, end, databaseName); code != 0 || len(ips) != 1 || ips[0] == fake {
		t.Fatalf("DNS did not rebuild the mapping: %v %v", code, ips)
	}
}

func checkInjectedReplacement(t *testing.T, first, second *exitEnd, fake netip.Addr) {
	t.Helper()
	if first.i.Plan().Generation != 0 || second.i.Plan().Generation == 0 {
		t.Fatal("physical ownership did not move to the replacement")
	}
	src := netip.MustParseAddrPort("10.8.0.2:40000")
	dst := netip.AddrPortFrom(fake, 443)
	first.i.Ack(splitroute.IPv4, splitroute.RouteReceipt{Generation: second.i.Plan().Generation})
	if packetVerdict(first.i.Outbound(tcp(src, dst))) != splitroute.Drop || packetVerdict(second.i.Outbound(tcp(src, dst))) != splitroute.Drop {
		t.Fatal("same-name replacement inherited an old flow")
	}
	second.verify(true)
	if packetVerdict(second.i.Outbound(tcp(src, dst))) != splitroute.Drop {
		t.Fatal("new owner inherited a DNS mapping")
	}
	if code, ips := askInjectedEnd(t, second, databaseName); code != 0 || len(ips) != 1 || ips[0] == fake || packetVerdict(second.i.Outbound(tcp(src, netip.AddrPortFrom(ips[0], 443)))) != splitroute.Pass {
		t.Fatalf("new owner could not build its own mapping: %v %v", code, ips)
	}
}

func askInjectedEnd(t *testing.T, end *exitEnd, name string) (dnsx.RCode, []netip.Addr) {
	t.Helper()
	if packetVerdict(end.i.Outbound(query(name, dnsx.TypeA))) != splitroute.Drop {
		t.Fatal("DNS query escaped")
	}
	_, _, payload, ok := pkt.UDPPayload(end.next(t))
	if !ok {
		t.Fatal("expected a UDP DNS response")
	}
	code, ips, ok := dnsAnswers(payload)
	if !ok {
		t.Fatal("invalid DNS response")
	}
	return code, ips
}

func TestInjectedMatcherReloadDuringFlow(t *testing.T) {
	t.Parallel()
	entered, release := make(chan struct{}), make(chan struct{}, 1)
	defer close(release)
	matcher := hostMatcher{match: func(in splitroute.MatchInput) (splitroute.Decision, bool) {
		if !in.DNS {
			close(entered)
			select {
			case <-release:
			case <-t.Context().Done():
			}
		}
		return splitroute.Decision{Action: splitroute.Tunnel, Exit: officePort}, true
	}}
	h := newHarness(t, splitroute.Settings{DNS: splitroute.DNSFakeIP, Matcher: matcher}, nil)
	code, ips := h.ask(t, databaseName, dnsx.TypeA)
	if code != 0 || len(ips) != 1 {
		t.Fatalf("DNS answer: %v %v", code, ips)
	}
	dst := netip.AddrPortFrom(ips[0], 443)
	b := tcp(netip.MustParseAddrPort("10.8.0.2:40000"), dst)
	verdict := make(chan splitroute.Verdict, 1)
	go func() { verdict <- packetVerdict(h.a.Outbound(b)) }()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("matcher was not called for the flow")
	}
	loaded := make(chan error, 1)
	go func() {
		loaded <- h.m.SetPolicy(splitroute.Settings{DNS: splitroute.DNSFakeIP, Rules: []string{rejectAll}})
	}()
	select {
	case err := <-loaded:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("matcher held the policy lock")
	}
	release <- struct{}{}
	select {
	case got := <-verdict:
		if f, _ := pkt.FlowOf(b); got != splitroute.Drop || f.Dst != dst {
			t.Fatalf("previous matcher rewrote the packet: %v %v", got, f.Dst)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("flow did not finish")
	}
	if code, _ := h.ask(t, databaseName, dnsx.TypeA); code != dnsx.RCodeNXDomain {
		t.Fatalf("built-in rules did not take over: %v", code)
	}
}

func checkDetachDuringResolution(ctx context.Context, t *testing.T, m *splitroute.Engine, a *splitroute.Attachment, entered <-chan struct{}, complete chan<- struct{}, injected <-chan struct{}) {
	t.Helper()
	if packetVerdict(a.Outbound(query("late.example", dnsx.TypeA))) != splitroute.Drop {
		t.Fatal("query escaped")
	}
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	a.Close()
	close(complete)
	select {
	case <-injected:
		t.Fatal("response survived detach")
	default:
	}
	if resolved, exists := splitroute.FakeMappingForTest(m, "late.example"); exists || resolved.IsValid() {
		t.Fatalf("late mapping: real %v, exists %v", resolved, exists)
	}
}

func TestTransportReentryWithdrawsPlan(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	sc := lifecycle.New(ctx, lifecycle.CancelOnError())
	defer func() { sc.Close(nil); <-sc.Finished() }()
	g := new(fakeGuard)
	m, err := splitroute.New(splitroute.Config{OnGuard: g.callback(), Policy: splitroute.Settings{Exit: "uplink"}})
	if err != nil {
		t.Fatal(err)
	}
	if err = m.Start(sc, splitroute.StartOptions{}); err != nil {
		t.Fatal(err)
	}
	peer := netip.MustParseAddrPort("203.0.113.8:443")
	for _, endpoint := range []netip.AddrPort{netip.MustParseAddrPort("192.0.2.8:443"), peer} {
		if err = m.SetTransportPeers([]netip.AddrPort{endpoint}); err != nil {
			t.Fatal(err)
		}
	}
	got := make(chan error, 1)
	a, err := m.Attach(sc, splitroute.Port{Name: "uplink", OnLoop: func(e error) { got <- e }})
	if err != nil {
		t.Fatal(err)
	}
	plan := a.Plan()
	if !plan.Global || !slices.Equal(plan.TransportPeers, []netip.AddrPort{peer}) ||
		!slices.Equal(plan.Exclude, []netip.Prefix{pfx("203.0.113.8/32")}) {
		t.Fatalf("plan %+v", plan)
	}
	checkTransportLoop(ctx, t, m, a, peer, got)
}

func checkTransportLoop(ctx context.Context, t *testing.T, m *splitroute.Engine, a *splitroute.Attachment, peer netip.AddrPort, got <-chan error) {
	t.Helper()
	b := pkt.UDPPacket(netip.MustParseAddrPort("192.0.2.2:5000"), peer, nil)
	if packetVerdict(a.Outbound(b)) != splitroute.Drop || a.Plan().Active() {
		t.Fatal("transport packet escaped")
	}
	if err := a.ReportLoop(); !errors.Is(err, splitroute.ErrLoop) {
		t.Fatal(err)
	}
	select {
	case e := <-got:
		if !errors.Is(e, splitroute.ErrLoop) {
			t.Fatal(e)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if e := m.Exits(); e.State != splitroute.ExitLost || !e.KillSwitch {
		t.Fatalf("egress %+v", e)
	}
}

func TestOutboundReturnsWhileDeviceInjectIsBlocked(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	sc := lifecycle.New(ctx, lifecycle.CancelOnError())
	defer func() { sc.Close(nil); <-sc.Finished() }()
	m, err := splitroute.New(splitroute.Config{Policy: splitroute.Settings{Exit: devicePort}})
	if err != nil {
		t.Fatal(err)
	}
	if opErr := m.Start(sc, splitroute.StartOptions{}); opErr != nil {
		t.Fatal(opErr)
	}
	entered, release := make(chan struct{}, 1), make(chan struct{})
	defer close(release)
	a, err := m.Attach(sc, splitroute.Port{Name: devicePort, OnInject: func([]byte) {
		entered <- struct{}{}
		<-release
	}})
	if err != nil {
		t.Fatal(err)
	}
	checkBlockedInjection(ctx, t, sc, a, entered)
}

func checkBlockedInjection(ctx context.Context, t *testing.T, sc *lifecycle.Scope, a *splitroute.Attachment, entered <-chan struct{}) {
	t.Helper()
	out := make(chan splitroute.Verdict, 1)
	if err := sc.Go("test.outbound", func(context.Context) error {
		out <- packetVerdict(a.Outbound(tcp6(addr("fd00::2"), addr("2001:db8::44"))))
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	select {
	case verdict := <-out:
		if verdict != splitroute.Drop {
			t.Fatal("unverified IPv6 route passed")
		}
	case <-ctx.Done():
		t.Fatal("Outbound waited for the device")
	}
	// Receipt publication can make progress during injected device I/O.
	a.Ack(splitroute.IPv6, splitroute.RouteReceipt{Generation: a.Plan().Generation})
	if packetVerdict(a.Outbound(tcp6(addr("fd00::2"), addr("2001:db8::44")))) != splitroute.Pass {
		t.Fatal("fresh receipt was not observed")
	}
}
