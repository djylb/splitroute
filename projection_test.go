package splitroute_test

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/djylb/dnsx"
	"github.com/djylb/lifecycle"

	"github.com/djylb/splitroute"
)

// TestBoundExitProjection: a name bound to an attached port other than the
// selected one is resolved by that port, routed only in that port's plan,
// answered after its readback, and withdrawn with its receipt and the port.
func TestBoundExitProjection(t *testing.T) {
	t.Parallel()
	const bound = "other.example"
	target := addr("203.0.113.7")
	matcher := hostMatcher{match: func(in splitroute.MatchInput) (splitroute.Decision, bool) {
		if in.Domain == bound || in.IP == target {
			return splitroute.Decision{Action: splitroute.Tunnel, Exit: homePort}, true
		}
		return splitroute.Decision{Action: splitroute.Tunnel, Exit: officePort}, true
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
	sel := addEnd(t, m, sc, 1, officePort, false)
	home := addEnd(t, m, sc, 2, homePort, false)
	if home.i.Plan().Generation != 0 {
		t.Fatal("an unbound port got a plan")
	}
	p := askBound(t, sel, home, bound, target)
	checkBoundFlow(t, sel, home, target, p.Generation)
	home.release()
	if code, ips := askInjectedEnd(t, sel, bound); code != dnsx.RCodeRefused || len(ips) != 0 {
		t.Fatalf("a closed bound port was answered: %v %v", code, ips)
	}
	if slices.Contains(sel.i.Plan().Extra, netip.PrefixFrom(target, 32)) {
		t.Fatal("the closed port's host moved to the selected port")
	}
}

// askBound asks for a bound name through the selected port while the bound
// port installs and reads back its projection, and returns that plan.
func askBound(t *testing.T, sel, home *exitEnd, name string, target netip.Addr) splitroute.Plan {
	t.Helper()
	host := netip.PrefixFrom(target, 32)
	installed := make(chan splitroute.Plan, 1)
	go func() {
		for {
			if p := home.i.Plan(); p.Generation != 0 {
				home.i.Ack(splitroute.IPv4, splitroute.RouteReceipt{Generation: p.Generation})
				splitroute.AdvanceForTest(home.i, p.Generation)
				installed <- p
				return
			}
			select {
			case <-t.Context().Done():
				return
			case <-time.After(time.Millisecond):
			}
		}
	}()
	code, ips := askInjectedEnd(t, sel, name)
	if code != 0 || !slices.Equal(ips, []netip.Addr{target}) {
		t.Fatalf("bound answer: %v %v", code, ips)
	}
	p := <-installed
	if p.Global || len(p.Include)+len(p.DNS) != 0 || !slices.Equal(p.Extra, []netip.Prefix{host}) {
		t.Fatalf("projection: %+v", p)
	}
	if slices.Contains(sel.i.Plan().Extra, host) {
		t.Fatal("the selected port routes a host bound elsewhere")
	}
	return p
}

// checkBoundFlow checks that a bound flow passes only its own port and
// follows that port's readback.
func checkBoundFlow(t *testing.T, sel, home *exitEnd, target netip.Addr, generation uint64) {
	t.Helper()
	src := netip.MustParseAddrPort("10.8.0.2:40000")
	flow := tcp(src, netip.AddrPortFrom(target, 443))
	if home.i.Outbound(flow) != splitroute.Pass || sel.i.Outbound(flow) != splitroute.Drop {
		t.Fatal("bound flow did not take its own port only")
	}
	home.i.Ack(splitroute.IPv4, splitroute.RouteReceipt{})
	if home.i.Outbound(flow) != splitroute.Drop {
		t.Fatal("a withdrawn receipt kept the flow")
	}
	home.i.Ack(splitroute.IPv4, splitroute.RouteReceipt{Generation: generation})
	if home.i.Outbound(flow) != splitroute.Pass {
		t.Fatal("a fresh readback did not restore the flow")
	}
}
