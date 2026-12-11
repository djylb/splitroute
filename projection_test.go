package splitroute_test

import (
	"context"
	"net/netip"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/djylb/dnsx"
	"github.com/djylb/tunx/pkt"

	"github.com/djylb/splitroute"
)

// exitMatcher binds names and prefixes to ports by rule.
type exitMatcher struct {
	hostMatcher
	bound map[string][]netip.Prefix
}

func (m exitMatcher) ExitPrefixes() map[string][]netip.Prefix { return m.bound }

// TestExplicitExitOverridesClaims: a rule's Exit binds a name and a prefix
// to its port ahead of another port's suffix and prefix claims. The fake
// mapping belongs to that port, its flows reach only that port, and its
// closing withdraws them and refuses the name.
func TestExplicitExitOverridesClaims(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		const bound = "db.corp.example"
		labNet := pfx("10.60.0.0/16")
		matcher := exitMatcher{bound: map[string][]netip.Prefix{labPort: {labNet}}, match: func(in splitroute.MatchInput) (splitroute.Decision, bool) {
			if in.Domain == bound || labNet.Contains(in.IP) {
				return splitroute.Decision{Action: splitroute.Tunnel, Exit: labPort}, true
			}
			return splitroute.Decision{Action: splitroute.Tunnel}, true
		}}
		engine, sc := startDispatchEngine(t, splitroute.Settings{Exit: exitPort, DNS: splitroute.DNSFakeIP, Matcher: matcher})
		engine.SetOrder([]string{"home", labPort, exitPort})
		target := netip.MustParseAddrPort("192.0.2.20:443")
		resolve := func(context.Context, string) ([]netip.Addr, time.Duration, error) {
			return []netip.Addr{target.Addr()}, time.Minute, nil
		}
		labPackets, replies := make(chan []byte, 4), make(chan []byte, 4)
		exit := attachDispatchPort(t, engine, sc, splitroute.Port{Name: exitPort, OnInject: func(b []byte) { replies <- b }})
		home := attachDispatchPort(t, engine, sc, splitroute.Port{Name: "home", OnResolve: resolve,
			Claims: splitroute.Claims{Suffix: []string{"corp.example"}, Reach: []netip.Prefix{pfx("10.60.1.0/24")}}})
		lab := attachDispatchPort(t, engine, sc, splitroute.Port{Name: labPort, OnResolve: resolve,
			OnForward: func(b []byte) { labPackets <- slices.Clone(b) }})
		ports := []*splitroute.Attachment{exit, home, lab}
		if p := lab.Plan(); !slices.Equal(p.Bound, []netip.Prefix{labNet}) || len(home.Plan().Bound)+len(exit.Plan().Bound) != 0 {
			t.Fatalf("bound plans: lab %+v", p)
		}
		if !slices.Contains(engine.DevicePlan(ports...).Routes(), labNet) {
			t.Fatal("a bound prefix is not installed")
		}
		for dst, want := range map[string]*splitroute.Attachment{"10.60.1.5": lab, "10.60.9.9": lab, "10.61.0.1": exit} {
			if got := engine.Select(addr(dst), ports...); got != want {
				t.Fatalf("dispatch %s = %p, want %p", dst, got, want)
			}
		}
		lab.Ack(splitroute.IPv4, splitroute.RouteReceipt{Generation: lab.Plan().Generation})
		if exit.Outbound(query(bound, dnsx.TypeA)) != splitroute.Drop {
			t.Fatal("DNS query escaped")
		}
		synctest.Wait()
		var fake netip.Addr
		select {
		case b := <-replies:
			_, _, q, _ := pkt.UDPPayload(b)
			code, addrs, ok := dnsAnswers(q)
			if !ok || code != 0 || len(addrs) != 1 || !splitroute.DefaultPool().Contains(addrs[0]) {
				t.Fatalf("fake DNS reply: %v %v", code, addrs)
			}
			fake = addrs[0]
		default:
			t.Fatal("missing DNS reply")
		}
		src := netip.MustParseAddrPort("10.8.0.2:40000")
		if exit.Outbound(tcp(src, netip.AddrPortFrom(fake, target.Port()))) != splitroute.Drop {
			t.Fatal("the ingress kept a flow bound elsewhere")
		}
		synctest.Wait()
		select {
		case b := <-labPackets:
			if f, ok := pkt.FlowOf(b); !ok || f.Dst != target {
				t.Fatalf("bound flow = %+v", f)
			}
		default:
			t.Fatal("the explicit exit did not receive the flow; the suffix claim won")
		}
		lab.Close()
		if engine.Select(addr("10.60.9.9"), exit, home) != exit || engine.Select(addr("10.60.1.5"), exit, home) != home {
			t.Fatal("claims did not take over after the bound port closed")
		}
		if exit.Outbound(tcp(src, netip.AddrPortFrom(fake, target.Port()))) != splitroute.Drop {
			t.Fatal("a closed port's flow passed")
		}
		synctest.Wait()
		if len(labPackets) != 0 {
			t.Fatal("a closed port received its flow")
		}
		if exit.Outbound(query(bound, dnsx.TypeA)) != splitroute.Drop {
			t.Fatal("DNS query escaped")
		}
		synctest.Wait()
		select {
		case b := <-replies:
			_, _, q, _ := pkt.UDPPayload(b)
			if code, addrs, _ := dnsAnswers(q); code != dnsx.RCodeRefused || len(addrs) != 0 {
				t.Fatalf("a closed explicit exit was answered: %v %v", code, addrs)
			}
		default:
			t.Fatal("missing DNS reply")
		}
	})
}
