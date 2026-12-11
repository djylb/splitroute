package splitroute_test

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/djylb/dnsx"
	"github.com/djylb/lifecycle"
	"github.com/djylb/tunx/pkt"

	"github.com/djylb/splitroute"
)

const boundName = "other.example"

// TestBoundExitProjection: a name bound to an attached port other than the
// selected one is resolved by that port, routed only in that port's plan
// (its real address, or in fake-IP mode its fake address bound to the
// port), answered after its readback, and withdrawn with its receipt and
// the port.
func TestBoundExitProjection(t *testing.T) {
	t.Parallel()
	for name, mode := range map[string]splitroute.DNSMode{"real": splitroute.DNSReal, "fake": splitroute.DNSFakeIP} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			testBoundExitProjection(t, mode)
		})
	}
}

func testBoundExitProjection(t *testing.T, mode splitroute.DNSMode) {
	t.Helper()
	target := addr("203.0.113.7")
	matcher := hostMatcher{match: func(in splitroute.MatchInput) (splitroute.Decision, bool) {
		if in.Domain == boundName || in.IP == target {
			return splitroute.Decision{Action: splitroute.Tunnel, Exit: homePort}, true
		}
		return splitroute.Decision{Action: splitroute.Tunnel, Exit: officePort}, true
	}}
	m, err := splitroute.New(splitroute.Config{Policy: splitroute.Settings{DNS: mode, Matcher: matcher}})
	if err != nil {
		t.Fatal(err)
	}
	sc := lifecycle.New(t.Context(), lifecycle.CancelOnError())
	t.Cleanup(func() { sc.Close(nil); <-sc.Finished() })
	if err = m.Start(sc, splitroute.StartOptions{}); err != nil {
		t.Fatal(err)
	}
	sel := addEnd(t, m, sc, 1, officePort, false)
	home := addEnd(t, m, sc, 2, homePort, false)
	if home.i.Plan().Generation != 0 {
		t.Fatal("an unbound port got a plan")
	}
	answer, p := askBound(t, sel, home)
	if mode == splitroute.DNSFakeIP != m.Settings().Prefix().Contains(answer) || mode == splitroute.DNSReal && answer != target {
		t.Fatalf("answered %v in mode %v", answer, mode)
	}
	checkBoundFlow(t, sel, home, answer, target, p.Generation)
	home.release()
	if code, ips := askInjectedEnd(t, sel, boundName); code != dnsx.RCodeRefused || len(ips) != 0 {
		t.Fatalf("a closed bound port was answered: %v %v", code, ips)
	}
	if mode == splitroute.DNSFakeIP {
		if mapped, _ := splitroute.FakeMappingForTest(m, boundName); mapped.IsValid() {
			t.Fatal("the closed port's fake mapping kept its address")
		}
	}
	if slices.Contains(sel.i.Plan().Extra, netip.PrefixFrom(answer, 32)) {
		t.Fatal("the closed port's route moved to the selected port")
	}
	src := netip.MustParseAddrPort("10.8.0.2:40000")
	if sel.i.Outbound(tcp(src, netip.AddrPortFrom(answer, 443))) != splitroute.Drop {
		t.Fatal("the selected port took over a closed port's flow")
	}
}

// askBound asks for the bound name through the selected port while the
// bound port installs and reads back its projection. It returns the
// answered address and the projected plan.
func askBound(t *testing.T, sel, home *exitEnd) (netip.Addr, splitroute.Plan) {
	t.Helper()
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
	code, ips := askInjectedEnd(t, sel, boundName)
	if code != 0 || len(ips) != 1 {
		t.Fatalf("bound answer: %v %v", code, ips)
	}
	p := <-installed
	host := netip.PrefixFrom(ips[0], 32)
	if p.Global || len(p.Include)+len(p.DNS) != 0 || !slices.Equal(p.Extra, []netip.Prefix{host}) {
		t.Fatalf("projection: %+v", p)
	}
	if slices.Contains(sel.i.Plan().Extra, host) {
		t.Fatal("the selected port routes a host bound elsewhere")
	}
	return ips[0], p
}

// checkBoundFlow checks that a bound flow passes only its own port, reaches
// the real target, has its replies translated back and follows that port's
// readback.
func checkBoundFlow(t *testing.T, sel, home *exitEnd, answer, target netip.Addr, generation uint64) {
	t.Helper()
	src := netip.MustParseAddrPort("10.8.0.2:40000")
	flow := func() []byte { return tcp(src, netip.AddrPortFrom(answer, 443)) }
	if sel.i.Outbound(flow()) != splitroute.Drop {
		t.Fatal("the selected port carried a flow bound elsewhere")
	}
	out := flow()
	if home.i.Outbound(out) != splitroute.Pass {
		t.Fatal("the bound port refused its flow")
	}
	if f, ok := pkt.FlowOf(out); !ok || f.Dst.Addr() != target {
		t.Fatalf("bound flow left for %v", f.Dst)
	}
	reply := tcp(netip.AddrPortFrom(target, 443), src)
	home.i.Inbound(reply)
	if f, ok := pkt.FlowOf(reply); !ok || f.Src.Addr() != answer {
		t.Fatalf("reply came from %v", f.Src)
	}
	home.i.Ack(splitroute.IPv4, splitroute.RouteReceipt{})
	if home.i.Outbound(flow()) != splitroute.Drop {
		t.Fatal("a withdrawn receipt kept the flow")
	}
	home.i.Ack(splitroute.IPv4, splitroute.RouteReceipt{Generation: generation})
	if home.i.Outbound(flow()) != splitroute.Pass {
		t.Fatal("a fresh readback did not restore the flow")
	}
}
