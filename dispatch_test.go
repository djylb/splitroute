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
	return startEngine(t, splitroute.Config{
		Clock: timeshim.NewFake(time.Unix(1000, 0)), Policy: policy, OnGuard: new(fakeGuard).callback(),
	})
}

func startEngine(tb testing.TB, cfg splitroute.Config) (*splitroute.Engine, *lifecycle.Scope) {
	tb.Helper()
	sc := lifecycle.New(tb.Context(), lifecycle.CancelOnError())
	tb.Cleanup(func() { sc.Close(nil); <-sc.Finished() })
	engine, err := splitroute.New(cfg)
	if err != nil {
		tb.Fatal(err)
	}
	if err := engine.Start(sc, splitroute.StartOptions{}); err != nil {
		tb.Fatal(err)
	}
	return engine, sc
}

func attachDispatchPort(tb testing.TB, engine *splitroute.Engine, sc *lifecycle.Scope, port splitroute.Port) *splitroute.Attachment {
	tb.Helper()
	a, err := engine.Attach(sc, port)
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(a.Close)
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
			Claims: splitroute.Claims{Suffix: []string{"example", corpSuffix}},
			OnResolve: func(context.Context, string, any) ([]netip.Addr, time.Duration, error) {
				return []netip.Addr{addr("192.0.2.30")}, time.Minute, nil
			},
		})
		first := attachDispatchPort(t, engine, sc, splitroute.Port{Name: firstPort,
			Claims: splitroute.Claims{Suffix: []string{"CORP.Example."}},
			OnResolve: func(context.Context, string, any) ([]netip.Addr, time.Duration, error) {
				return []netip.Addr{target.Addr()}, time.Minute, nil
			},
			OnForward: func(b []byte, _ any) { packets <- slices.Clone(b) },
			OnSource:  func(netip.Addr) netip.Addr { return firstSource },
		})
		ask := func() netip.Addr {
			t.Helper()
			if got, _ := exit.Outbound(query("db.corp.example", dnsx.TypeA)); got != splitroute.Drop {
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
			if got, _ := ingress.Outbound(tcp(src, fakeDst)); got != splitroute.Drop {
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
		if packetVerdict(exit.Outbound(tcp(src, fakeDst))) != splitroute.Drop || first.Inbound(reply()) != splitroute.Drop {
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

func resolveFakeIP(tb testing.TB, ingress *splitroute.Attachment, replies <-chan []byte, name string) netip.Addr {
	tb.Helper()
	ingress.Outbound(query(name, dnsx.TypeA))
	_, _, reply, udp := pkt.UDPPayload(<-replies)
	code, addrs, ok := dnsAnswers(reply)
	if !udp || !ok || code != 0 || len(addrs) != 1 || !splitroute.DefaultPool().Contains(addrs[0]) {
		tb.Fatalf("fake DNS reply: %v %v", code, addrs)
	}
	return addrs[0]
}

const (
	renewRoute    = "renew"
	expireRoute   = "expire"
	revokeBinding = "revoke"
)

// Hold the first callback so the next packets cross a state change in the queue.
func TestQueuedFakeIPForward(t *testing.T) {
	t.Parallel()
	for _, change := range []string{renewRoute, expireRoute, "withdraw", "route", revokeBinding, "retire", "reload", "detach", "sweep", "shutdown"} {
		t.Run(change, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) { checkQueuedForward(t, change) })
		})
	}
}

func checkQueuedForward(t *testing.T, change string) {
	t.Helper()
	clk := timeshim.NewFake(time.Unix(1000, 0))
	policy := splitroute.Settings{Exit: exitPort, DNS: splitroute.DNSFakeIP, Rules: []string{matchTunnelRule}}
	cfg := splitroute.Config{Clock: clk, Policy: policy}
	revoked := make(chan struct{})
	if change == revokeBinding {
		cfg.OnDNSOwner = func(string) (string, int64, <-chan struct{}) { return labPort, 0, revoked }
	}
	engine, sc := startEngine(t, cfg)
	replies := make(chan []byte, 1)
	ingress := attachDispatchPort(t, engine, sc, splitroute.Port{
		Name: exitPort, OnInject: func(packet []byte) { replies <- packet },
	})
	resume := make(chan struct{})
	var ports []uint16
	owner := attachDispatchPort(t, engine, sc, splitroute.Port{
		Name: labPort, Claims: splitroute.Claims{Suffix: []string{databaseName}},
		OnResolve: func(context.Context, string, any) ([]netip.Addr, time.Duration, error) {
			return []netip.Addr{addr("192.0.2.20")}, time.Minute, nil
		},
		OnForward: func(packet []byte, _ any) {
			flow, _ := pkt.FlowOf(packet)
			ports = append(ports, flow.Dst.Port())
			<-resume
		},
	})
	fake := resolveFakeIP(t, ingress, replies, databaseName)
	if change == expireRoute || change == renewRoute {
		owner.Ack(splitroute.IPv4, splitroute.RouteReceipt{Generation: owner.Plan().Generation, ValidUntil: clk.Now().Add(time.Minute)})
	}
	src := netip.MustParseAddrPort("10.8.0.2:40000")
	for _, port := range []uint16{443, 444, 445} {
		ingress.Outbound(tcp(src, netip.AddrPortFrom(fake, port)))
	}
	synctest.Wait()
	want := []uint16{443}
	switch change {
	case renewRoute:
		owner.Ack(splitroute.IPv4, splitroute.RouteReceipt{Generation: owner.Plan().Generation})
		clk.Advance(time.Minute)
		want = append(want, 444, 445)
	case expireRoute:
		clk.Advance(time.Minute)
	case "withdraw":
		owner.Ack(splitroute.IPv4, splitroute.RouteReceipt{})
	case "route":
		owner.SetClaims(splitroute.Claims{Suffix: []string{databaseName}, Include: []netip.Prefix{pfx("203.0.113.0/24")}})
	case "transport":
		if err := engine.SetTransportPeers([]netip.AddrPort{netip.MustParseAddrPort("192.0.2.20:443")}); err != nil {
			t.Fatal(err)
		}
	case revokeBinding:
		close(revoked)
	case "retire":
		owner.SetClaims(splitroute.Claims{})
	case "reload":
		if err := engine.SetPolicy(policy); err != nil {
			t.Error(err)
		}
	case "detach":
		ingress.Close()
	case "shutdown":
		go func() {
			if err := engine.Close(); err != nil {
				t.Error(err)
			}
		}()
		synctest.Wait()
		select {
		case <-engine.Done():
			t.Error("engine closed before the callback returned")
		default:
		}
	case "sweep":
		clk.Advance(splitroute.ConnIdleForTest)
		synctest.Wait()
	}
	close(resume)
	synctest.Wait()
	if !slices.Equal(ports, want) {
		t.Fatalf("forwarded ports = %v, want %v", ports, want)
	}
}

func TestTransportPeerTraffic(t *testing.T) {
	t.Parallel()
	for _, pair := range [][2]string{{"192.0.2.1:1234", "203.0.113.9:443"}, {"[2001:db8::1]:1234", "[2001:db8::2]:443"}} {
		t.Run(pair[1], func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				m, sc := startDispatchEngine(t, splitroute.Settings{Exit: exitPort})
				src, dst := netip.MustParseAddrPort(pair[0]), netip.MustParseAddrPort(pair[1])
				if err := m.SetTransportPeers([]netip.AddrPort{dst}); err != nil {
					t.Fatal(err)
				}
				var reply []byte
				a := attachDispatchPort(t, m, sc, splitroute.Port{Name: exitPort, OnInject: func(b []byte) { reply = b },
					IsTransport: func(f pkt.Flow) bool { return f.Src == src && f.Dst == dst && f.Proto == pkt.ProtoUDP }})
				before := a.Plan()
				for _, packet := range [][]byte{pkt.UDPPacket(netip.AddrPortFrom(src.Addr(), 1235), dst, nil), pkt.UDPPacket(src, netip.AddrPortFrom(dst.Addr(), 80), nil)} {
					reply = nil
					if packetVerdict(a.Outbound(packet)) != splitroute.Drop {
						t.Fatal("peer traffic escaped")
					}
					synctest.Wait()
					if len(reply) == 0 || a.Plan().Generation != before.Generation {
						t.Fatal("expected a rejection with unchanged routes")
					}
				}
				if packetVerdict(a.Outbound(pkt.UDPPacket(src, dst, nil))) != splitroute.Drop || a.Plan().Active() {
					t.Fatal("transport reentry did not withdraw routes")
				}
			})
		})
	}
}
