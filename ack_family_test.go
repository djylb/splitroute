package splitroute_test

import (
	"context"
	"fmt"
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

// A device reports one family after the other. The first report must not
// end the wait of an answer whose route belongs to the other family.
func TestHostRouteWaitsForItsFamily(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		want         netip.Addr
		name         string
		typ          dnsx.Type
		first, other splitroute.Family
	}{
		{netip.MustParseAddr("192.0.2.12"), "A", dnsx.TypeA, splitroute.IPv6, splitroute.IPv4},
		{netip.MustParseAddr("2001:db8:45::1"), "AAAA", dnsx.TypeAAAA, splitroute.IPv4, splitroute.IPv6},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				matcher := exitMatcher{match: func(splitroute.MatchInput) (splitroute.Decision, bool) {
					return splitroute.Decision{Action: splitroute.Tunnel, Exit: labPort}, true
				}}
				engine, sc := startEngine(t, splitroute.Config{Clock: timeshim.NewFake(time.Unix(1000, 0)), OnGuard: new(fakeGuard).callback(), Policy: splitroute.Settings{DNS: splitroute.DNSReal, Exit: labPort, Matcher: matcher}})
				replies := make(chan []byte, 1)
				a := attachDispatchPort(t, engine, sc, splitroute.Port{Name: labPort, OnInject: func(p []byte) { replies <- p }, OnResolve: func(context.Context, string, any) ([]netip.Addr, time.Duration, error) {
					return []netip.Addr{c.want}, time.Minute, nil
				}})
				ack := func(f splitroute.Family) {
					a.Ack(f, splitroute.RouteReceipt{Generation: a.Plan().Generation})
					synctest.Wait()
				}
				ack(c.first)
				ack(c.other)
				before := a.Plan().Generation
				a.Outbound(query("www.example", c.typ))
				synctest.Wait()
				if a.Plan().Generation == before {
					t.Fatal("the answer needed no host route")
				}
				ack(c.first)
				select {
				case <-replies:
					t.Fatal("answered before the route of its family was read back")
				default:
				}
				ack(c.other)
				select {
				case b := <-replies:
					_, _, payload, _ := pkt.UDPPayload(b)
					if _, got, ok := dnsAnswers(payload); !ok || !slices.Equal(got, []netip.Addr{c.want}) {
						t.Fatal(got)
					}
				default:
					t.Fatal("no answer after the readback")
				}
			})
		})
	}
}

// localDNS answers names on this host and routes their addresses into the port.
func localDNS(t *testing.T, want netip.Addr) (*splitroute.Attachment, *lifecycle.Scope, chan []byte) {
	t.Helper()
	engine, sc := startEngine(t, splitroute.Config{Clock: timeshim.NewFake(time.Unix(1000, 0)), OnGuard: new(fakeGuard).callback(),
		OnLocal: func(_ context.Context, name string) ([]netip.Addr, time.Duration, error) {
			if name == "new.example" {
				return []netip.Addr{want.Next()}, time.Minute, nil
			}
			return []netip.Addr{want}, time.Minute, nil
		},
		Policy: splitroute.Settings{DNS: splitroute.DNSReal, Rules: []string{"DOMAIN,www.example,tunnel", "DOMAIN,new.example,tunnel", "MATCH,direct"}}})
	replies := make(chan []byte, 4)
	a := attachDispatchPort(t, engine, sc, splitroute.Port{Name: labPort, OnInject: func(p []byte) { replies <- p }})
	return a, sc, replies
}

func localAnswer(t *testing.T, replies <-chan []byte) []netip.Addr {
	t.Helper()
	synctest.Wait()
	select {
	case b := <-replies:
		_, _, payload, _ := pkt.UDPPayload(b)
		code, got, ok := dnsAnswers(payload)
		if !ok || code != dnsx.RCodeOK {
			t.Fatal(code, got)
		}
		return got
	default:
		t.Fatal("the answer still waits")
		return nil
	}
}

// The clock of these tests stands still, so an answer never used the time
// limit of the wait.
func TestHostRouteOfUnavailableFamily(t *testing.T) {
	t.Parallel()
	v4, v6 := netip.MustParseAddr("192.0.2.12"), netip.MustParseAddr("2001:db8:45::1")
	for _, c := range []struct {
		want        netip.Addr
		name        string
		unavailable splitroute.RouteReceipt
		typ         dnsx.Type
		live, lost  splitroute.Family
	}{
		{v6, "AAAA", splitroute.RouteReceipt{}, dnsx.TypeAAAA, splitroute.IPv4, splitroute.IPv6},
		{v6, "AAAA error", splitroute.RouteReceipt{Err: errReadback}, dnsx.TypeAAAA, splitroute.IPv4, splitroute.IPv6},
		{v4, "A", splitroute.RouteReceipt{}, dnsx.TypeA, splitroute.IPv6, splitroute.IPv4},
	} {
		for _, watched := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/watched=%v", c.name, watched), func(t *testing.T) {
				t.Parallel()
				synctest.Test(t, func(t *testing.T) {
					a, sc, replies := localDNS(t, c.want)
					report := func() {
						a.Ack(c.live, splitroute.RouteReceipt{Generation: a.Plan().Generation})
						a.Ack(c.lost, c.unavailable)
					}
					report()
					if watched {
						if err := sc.Go("watch", func(ctx context.Context) error { a.Watch(ctx, report); return nil }); err != nil {
							t.Fatal(err)
						}
						synctest.Wait()
					}
					a.Outbound(query("www.example", c.typ))
					if got := localAnswer(t, replies); len(got) != 0 {
						t.Fatal(got)
					}
				})
			})
		}
	}
}

func TestHostRouteWaitEndsWithItsFamily(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		want := netip.MustParseAddr("2001:db8:45::1")
		a, _, replies := localDNS(t, want)
		ack := func(f splitroute.Family) { a.Ack(f, splitroute.RouteReceipt{Generation: a.Plan().Generation}) }
		ack(splitroute.IPv6)
		waiting := func(name string) {
			t.Helper()
			a.Outbound(query(name, dnsx.TypeAAAA))
			synctest.Wait()
			if len(replies) != 0 {
				t.Fatal("answered before the readback")
			}
		}
		waiting("www.example")
		a.Ack(splitroute.IPv6, splitroute.RouteReceipt{})
		if got := localAnswer(t, replies); len(got) != 0 {
			t.Fatal(got)
		}
		ack(splitroute.IPv6)
		waiting("new.example")
		ack(splitroute.IPv6)
		if got := localAnswer(t, replies); !slices.Equal(got, []netip.Addr{want.Next()}) {
			t.Fatal(got)
		}
	})
}
