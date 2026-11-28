package splitroute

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
)

func TestDetachedDNSCannotInstallMapping(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	sc := lifecycle.New(ctx, lifecycle.CancelOnError())
	defer func() { sc.Close(nil); <-sc.Finished() }()
	m, err := New(Config{Policy: Settings{DNS: DNSFakeIP, Rules: []string{"MATCH,tunnel"}}})
	if err != nil {
		t.Fatal(err)
	}
	if err = m.Start(sc, StartOptions{}); err != nil {
		t.Fatal(err)
	}
	entered, complete := make(chan struct{}), make(chan struct{})
	injected := make(chan struct{}, 1)
	a, err := m.Attach(sc, Port{
		OnResolve: func(ctx context.Context, _ string) ([]netip.Addr, time.Duration, error) {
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
	a.Ack(IPv4, RouteReceipt{Generation: a.Plan().Generation})
	if a.Outbound(query("late.example", dnsx.TypeA)) != Drop {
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
	if e := m.pool.byName["late.example"]; e == nil || e.real.IsValid() {
		t.Fatalf("late mapping %+v", e)
	}
}

func TestTransportReentryWithdrawsPlan(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	sc := lifecycle.New(ctx, lifecycle.CancelOnError())
	defer func() { sc.Close(nil); <-sc.Finished() }()
	g := new(fakeGuard)
	m, err := New(Config{OnGuard: g.fn, Policy: Settings{Exit: "uplink"}})
	if err != nil {
		t.Fatal(err)
	}
	if err = m.Start(sc, StartOptions{}); err != nil {
		t.Fatal(err)
	}
	peer := netip.MustParseAddrPort("203.0.113.8:443")
	for _, endpoint := range []netip.AddrPort{netip.MustParseAddrPort("192.0.2.8:443"), peer} {
		if err = m.SetTransportPeers([]netip.AddrPort{endpoint}); err != nil {
			t.Fatal(err)
		}
	}
	got := make(chan error, 1)
	a, err := m.Attach(sc, Port{Name: "uplink", OnLoop: func(e error) { got <- e }})
	if err != nil {
		t.Fatal(err)
	}
	plan := a.Plan()
	if !plan.Global || !slices.Equal(plan.TransportPeers, []netip.AddrPort{peer}) ||
		!slices.Equal(plan.Exclude, []netip.Prefix{pfx("203.0.113.8/32")}) {
		t.Fatalf("plan %+v", plan)
	}
	b := pkt.UDPPacket(netip.MustParseAddrPort("192.0.2.2:5000"), peer, nil)
	if a.Outbound(b) != Drop || a.Plan().Active() {
		t.Fatal("transport packet escaped")
	}
	if err := a.ReportLoop(); !errors.Is(err, ErrLoop) {
		t.Fatal(err)
	}
	select {
	case e := <-got:
		if !errors.Is(e, ErrLoop) {
			t.Fatal(e)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if e := m.Exits(); e.State != ExitLost || !e.KillSwitch {
		t.Fatalf("egress %+v", e)
	}
}

func TestOutboundReturnsWhileDeviceInjectIsBlocked(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	sc := lifecycle.New(ctx, lifecycle.CancelOnError())
	defer func() { sc.Close(nil); <-sc.Finished() }()
	m, err := New(Config{Policy: Settings{Exit: "device"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Start(sc, StartOptions{}); err != nil {
		t.Fatal(err)
	}
	entered, release := make(chan struct{}, 1), make(chan struct{})
	defer close(release)
	a, err := m.Attach(sc, Port{Name: "device", OnInject: func([]byte) {
		entered <- struct{}{}
		<-release
	}})
	if err != nil {
		t.Fatal(err)
	}
	out := make(chan Verdict, 1)
	if err := sc.Go("test.outbound", func(context.Context) error {
		out <- a.Outbound(tcp6(addr("fd00::2"), addr("2001:db8::44")))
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
		if verdict != Drop {
			t.Fatal("unverified IPv6 route passed")
		}
	case <-ctx.Done():
		t.Fatal("Outbound waited for the device")
	}
	// Receipt publication can make progress during injected device I/O.
	a.Ack(IPv6, RouteReceipt{Generation: a.Plan().Generation})
	if a.Outbound(tcp6(addr("fd00::2"), addr("2001:db8::44"))) != Pass {
		t.Fatal("fresh receipt was not observed")
	}
}
