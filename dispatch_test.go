package splitroute_test

import (
	"context"
	"net/netip"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/djylb/dnsx"
	"github.com/djylb/lifecycle"
	"github.com/djylb/splitroute"
	"github.com/djylb/timeshim"
	"github.com/djylb/tunx/pkt"
)

func startDispatchEngine(t *testing.T, policy splitroute.Settings) (*splitroute.Engine, *lifecycle.Scope) {
	t.Helper()
	sc := lifecycle.New(t.Context(), lifecycle.CancelOnError())
	t.Cleanup(func() { sc.Close(nil); <-sc.Finished() })
	engine, err := splitroute.New(splitroute.Config{
		Clock: timeshim.NewFake(time.Unix(1000, 0)), Policy: policy, OnGuard: new(fakeGuard).callback(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.Start(sc, splitroute.StartOptions{}); err != nil {
		t.Fatal(err)
	}
	return engine, sc
}

func attachDispatchPort(t *testing.T, engine *splitroute.Engine, sc *lifecycle.Scope, port splitroute.Port) *splitroute.Attachment {
	t.Helper()
	a, err := engine.Attach(sc, port)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.Close)
	a.Ack(splitroute.IPv4, splitroute.RouteReceipt{Generation: a.Plan().Generation})
	return a
}

func TestSharedDevicePlansAndDispatch(t *testing.T) {
	t.Parallel()
	for _, order := range [][]string{{firstPort, secondPort}, {secondPort, firstPort}} {
		t.Run(order[0]+"_starts_first", func(t *testing.T) {
			t.Parallel()
			engine, sc := startDispatchEngine(t, splitroute.Settings{Exit: exitPort, DNS: splitroute.DNSFakeIP})
			engine.SetOrder([]string{firstPort, secondPort, exitPort})
			firstNet, secondNet, common := pfx("192.0.2.0/24"), pfx("198.51.100.0/24"), pfx("203.0.113.0/24")
			claims := map[string]splitroute.Claims{
				firstPort:  {Reach: []netip.Prefix{firstNet, common}},
				secondPort: {Include: []netip.Prefix{secondNet, common}},
			}
			exit := attachDispatchPort(t, engine, sc, splitroute.Port{Name: exitPort})
			firstStarted := attachDispatchPort(t, engine, sc, splitroute.Port{Name: order[0], Claims: claims[order[0]]})
			secondStarted := attachDispatchPort(t, engine, sc, splitroute.Port{Name: order[1], Claims: claims[order[1]]})
			first, second := firstStarted, secondStarted
			if order[0] == secondPort {
				first, second = second, first
			}
			ports := []*splitroute.Attachment{exit, first, second}
			if p := first.Plan(); p.Generation == 0 || p.Global || !slices.Equal(p.Reach, claims[firstPort].Reach) || len(p.Extra) != 0 {
				t.Fatalf("first logical plan: %+v", p)
			}
			if p := second.Plan(); p.Generation == 0 || p.Global || !slices.Equal(p.Include, claims[secondPort].Include) || len(p.Extra) != 0 {
				t.Fatalf("second logical plan: %+v", p)
			}
			physical := engine.DevicePlan(ports...)
			wantRoutes := []netip.Prefix{pfx("0.0.0.0/0"), pfx("::/0"), secondNet, common, firstNet, splitroute.DefaultPool()}
			if got := physical.Routes(); !slices.Equal(got, wantRoutes) || len(physical.DNS) != 1 {
				t.Fatalf("installed routes = %v, DNS = %v", got, physical.DNS)
			}
			check := func(dst netip.Addr, want *splitroute.Attachment) {
				t.Helper()
				if got := engine.Select(dst, ports...); got != want {
					t.Fatalf("dispatch %s = %p, want %p", dst, got, want)
				}
			}
			check(firstNet.Addr(), first)
			check(secondNet.Addr(), second)
			check(common.Addr(), first)
			check(addr("10.10.0.1"), exit)
			first.Close()
			check(common.Addr(), second)
			check(firstNet.Addr(), exit)
			exit.Close()
			check(firstNet.Addr(), nil)
			check(common.Addr(), second)
		})
	}
}

func TestSharedDeviceFakeIPBindingAndWithdrawal(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		engine, sc := startDispatchEngine(t, splitroute.Settings{Exit: exitPort, DNS: splitroute.DNSFakeIP, Rules: []string{matchTunnelRule}})
		engine.SetOrder([]string{firstPort, secondPort, exitPort})
		src := netip.MustParseAddrPort("10.8.0.2:40000")
		target := netip.MustParseAddrPort("192.0.2.20:443")
		firstSource := addr("10.9.0.2")
		packets, replies := make(chan []byte, 4), make(chan []byte, 4)
		exit := attachDispatchPort(t, engine, sc, splitroute.Port{Name: exitPort, OnInject: func(b []byte) { replies <- b }})
		second := attachDispatchPort(t, engine, sc, splitroute.Port{Name: secondPort,
			Claims: splitroute.Claims{Suffix: []string{"example", "corp.example"}},
			OnResolve: func(context.Context, string) ([]netip.Addr, time.Duration, error) {
				return []netip.Addr{addr("192.0.2.30")}, time.Minute, nil
			},
		})
		first := attachDispatchPort(t, engine, sc, splitroute.Port{Name: firstPort,
			Claims: splitroute.Claims{Suffix: []string{"CORP.Example."}},
			OnResolve: func(context.Context, string) ([]netip.Addr, time.Duration, error) {
				return []netip.Addr{target.Addr()}, time.Minute, nil
			},
			OnForward: func(b []byte) { packets <- slices.Clone(b) },
			OnSource:  func(netip.Addr) netip.Addr { return firstSource },
		})
		ask := func() netip.Addr {
			t.Helper()
			if got := exit.Outbound(query("db.corp.example", dnsx.TypeA)); got != splitroute.Drop {
				t.Fatalf("outbound DNS = %v", got)
			}
			synctest.Wait()
			select {
			case b := <-replies:
				_, _, q, _ := pkt.UDPPayload(b)
				code, addrs, ok := dnsAnswers(q)
				if !ok || code != 0 || len(addrs) != 1 || !splitroute.DefaultPool().Contains(addrs[0]) {
					t.Fatalf("fake DNS reply: %v %v", code, addrs)
				}
				return addrs[0]
			default:
				t.Fatal("missing DNS reply")
				return netip.Addr{}
			}
		}
		fake := ask()
		fakeDst := netip.AddrPortFrom(fake, target.Port())
		for _, ingress := range []*splitroute.Attachment{exit, second} {
			if got := ingress.Outbound(tcp(src, fakeDst)); got != splitroute.Drop {
				t.Fatalf("duplicate send on ingress: %v", got)
			}
			synctest.Wait()
			select {
			case b := <-packets:
				if f, ok := pkt.FlowOf(b); !ok || f.Src.Addr() != firstSource || f.Dst != target {
					t.Fatalf("translated packet = %+v", f)
				}
			default:
				t.Fatal("bound attachment did not receive translated traffic")
			}
		}
		reply := func() []byte { return tcp(target, netip.AddrPortFrom(firstSource, src.Port())) }
		if first.Inbound(reply()) != splitroute.Drop {
			t.Fatal("cross-ingress reply went to the bound attachment's device")
		}
		synctest.Wait()
		if len(replies) != 1 {
			t.Fatalf("reverse delivery count = %d", len(replies))
		}
		if f, ok := pkt.FlowOf(<-replies); !ok || f.Src != fakeDst || f.Dst != src {
			t.Fatalf("reverse translation = %+v", f)
		}
		first.Close()
		if exit.Outbound(tcp(src, fakeDst)) != splitroute.Drop || first.Inbound(reply()) != splitroute.Drop {
			t.Fatal("withdrawn fake flow passed")
		}
		if replacement := ask(); replacement == fake {
			t.Fatal("withdrawn address was immediately reused")
		}
		synctest.Wait()
		if len(packets) != 0 || len(replies) != 0 {
			t.Fatal("withdrawn flow was delivered after revocation")
		}
	})
}
