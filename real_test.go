package splitroute_test

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/djylb/dnsx"
	"github.com/djylb/splitroute"
	"github.com/djylb/timeshim"
	"github.com/djylb/tunx/pkt"
)

type realFixture struct {
	engine  *splitroute.Engine
	port    *splitroute.Attachment
	replies chan []byte
	advance func(time.Duration)
	dst     netip.AddrPort
	calls   atomic.Int64
}

func realDNS(tb testing.TB, limit int) *realFixture {
	tb.Helper()
	clk := timeshim.NewFake(time.Unix(1000, 0))
	r := &realFixture{dst: netip.MustParseAddrPort("192.0.2.12:443"), replies: make(chan []byte, 1)}
	r.advance = func(d time.Duration) { clk.Advance(d) }
	east, west := make(chan struct{}), make(chan struct{})
	matcher := exitMatcher{match: func(in splitroute.MatchInput) (splitroute.Decision, bool) {
		if !in.DNS {
			r.calls.Add(1)
		}
		if in.Domain == "local.example" || len(in.Domain) > 0 && in.Domain[0] == 'd' {
			return splitroute.Decision{Action: splitroute.Direct}, true
		}
		if in.Domain == secondDomain && in.DNS {
			return splitroute.Decision{Deferred: true, Exit: labPort}, true
		}
		done := east
		if in.Domain == "other.example" || in.Domain == secondDomain && (in.Port != 443 || in.Protocol != pkt.ProtoTCP) {
			done = west
		}
		return splitroute.Decision{Action: splitroute.Tunnel, Exit: labPort, Target: done, Done: done}, true
	}}
	resolve := func(name string) []netip.Addr {
		ip := r.dst.Addr()
		if name == "local.example" || name == "new.example" {
			ip = ip.Next()
		}
		return []netip.Addr{ip}
	}
	local := func(_ context.Context, name string) ([]netip.Addr, time.Duration, error) {
		return resolve(name), time.Minute, nil
	}
	engine, sc := startEngine(tb, splitroute.Config{Clock: clk, MaxHostRoutes: limit, OnGuard: new(fakeGuard).callback(), OnLocal: local, Policy: splitroute.Settings{DNS: splitroute.DNSReal, Exit: labPort, Matcher: matcher}})
	r.engine = engine
	r.port = attachDispatchPort(tb, engine, sc, splitroute.Port{Name: labPort, OnInject: func(p []byte) { r.replies <- p }, OnResolve: func(_ context.Context, name string, _ any) ([]netip.Addr, time.Duration, error) {
		return resolve(name), time.Minute, nil
	}})
	if err := sc.Go("watch", func(ctx context.Context) error {
		r.port.Watch(ctx, func() { r.port.Ack(splitroute.IPv4, splitroute.RouteReceipt{Generation: r.port.Plan().Generation}) })
		return nil
	}); err != nil {
		tb.Fatal(err)
	}
	return r
}

func (r *realFixture) ask(tb testing.TB, name string, want int) {
	tb.Helper()
	r.port.Outbound(query(name, dnsx.TypeA))
	select {
	case reply := <-r.replies:
		_, _, q, _ := pkt.UDPPayload(reply)
		_, ips, ok := dnsAnswers(q)
		if !ok || len(ips) != want {
			tb.Fatalf("%s: got %v, want %d answers", name, ips, want)
		}
	case <-tb.Context().Done():
		tb.Fatal("missing reply")
	}
}

func TestRealNames(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"protected", "direct", "capacity", "expiry", "conditional"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				switch mode {
				case "protected", "direct":
					r := realDNS(t, 0)
					for i := range 50 {
						r.ask(t, fmt.Sprintf("%s%d.example", mode, i), 1)
					}
				case "capacity":
					r := realDNS(t, 1)
					r.ask(t, firstDomain, 1)
					r.ask(t, "local.example", 1)
					r.ask(t, "another.example", 1)
					r.ask(t, "new.example", 0)
					if !slices.Contains(r.engine.RuleStatus().Skipped, splitroute.HostNameLimit) {
						t.Error("missing capacity reason")
					}
					r.ask(t, "other.example", 0)
					r.ask(t, "direct.example", 1)
					packet := tcp(netip.MustParseAddrPort("10.0.0.2:8000"), r.dst)
					if v, _ := r.port.Outbound(packet); v != splitroute.Drop {
						t.Error("untracked direct name borrowed the protected route")
					}
					r.advance(splitroute.HostLifeForTest)
					synctest.Wait()
					r.ask(t, "new.example", 1)
					if len(r.engine.RuleStatus().Skipped) != 0 {
						t.Error("capacity warning survived expiry")
					}
				case "expiry":
					r := realDNS(t, 0)
					before := r.port.Plan().Generation
					r.ask(t, "local.example", 1)
					synctest.Wait()
					r.advance(splitroute.HostLifeForTest)
					synctest.Wait()
					if after := r.port.Plan().Generation; after != before {
						t.Fatalf("direct answer changed generation %d to %d", before, after)
					}
				case "conditional":
					r := realDNS(t, 0)
					r.ask(t, firstDomain, 1)
					r.ask(t, secondDomain, 1)
					src := netip.MustParseAddrPort("10.0.0.2:8000")
					for i := range 3 {
						for _, port := range []uint16{443, 80} {
							v, _ := r.port.Outbound(tcp(src, netip.AddrPortFrom(r.dst.Addr(), port)))
							if (v == splitroute.Pass) != (port == 443) {
								t.Fatalf("port %d verdict %v", port, v)
							}
						}
						if i > 0 && r.calls.Load() > 4 {
							t.Fatal("repeated sibling match")
						}
					}
					if v, _ := r.port.Outbound(pkt.UDPPacket(src, r.dst, nil)); v != splitroute.Drop {
						t.Error("protocol shared a cache entry")
					}
					if !slices.Contains(r.engine.RuleStatus().Skipped, splitroute.SharedAddressConflict) {
						t.Error("missing transport conflict")
					}
					old := r.engine.Settings()
					updated := old
					updated.Matcher = exitMatcher{match: func(in splitroute.MatchInput) (splitroute.Decision, bool) {
						if !in.DNS && in.Domain == secondDomain {
							return splitroute.Decision{Action: splitroute.Reject}, true
						}
						return old.Matcher.Match(in)
					}}
					if err := r.engine.SetPolicy(updated); err != nil {
						t.Fatal(err)
					}
					synctest.Wait()
					if v, _ := r.port.Outbound(tcp(src, r.dst)); v != splitroute.Drop {
						t.Error("previous generation survived reload")
					}
					if err := r.engine.SetPolicy(old); err != nil {
						t.Fatal(err)
					}
					synctest.Wait()
					if v, _ := r.port.Outbound(tcp(src, r.dst)); v != splitroute.Pass {
						t.Error("compatible reload rejected")
					}
				}
			})
		})
	}
}

func BenchmarkSharedRealAddress(b *testing.B) {
	for _, n := range []int{1, 50} {
		b.Run(strconv.Itoa(n), func(b *testing.B) {
			r := realDNS(b, 0)
			for i := range n {
				r.ask(b, fmt.Sprintf("name%d.example", i), 1)
			}
			packet := tcp(netip.MustParseAddrPort("10.0.0.2:8000"), r.dst)
			if allocs := testing.AllocsPerRun(100, func() { r.port.Outbound(packet) }); allocs != 0 {
				b.Fatalf("outbound allocated %v times", allocs)
			}
			b.ReportAllocs()
			for b.Loop() {
				if v, _ := r.port.Outbound(packet); v != splitroute.Pass {
					b.Fatal(v)
				}
			}
		})
	}
}
