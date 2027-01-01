package splitroute_test

import (
	"context"
	"encoding/binary"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/djylb/dnsx"
	"github.com/djylb/timeshim"
	"github.com/djylb/tunx/pkt"

	"github.com/djylb/splitroute"
)

// exitMatcher binds names and prefixes to ports by rule.
type exitMatcher struct {
	bound map[string][]netip.Prefix
	hostMatcher
}

func (m exitMatcher) ExitPrefixes() map[string][]netip.Prefix { return m.bound }

// TestExplicitExitOverridesClaims: a rule's Exit binds a name and a prefix
// to its port ahead of another port's suffix and prefix claims. The fake
// mapping belongs to that port, its flows reach only that port, and its
// closing withdraws them and refuses the name.
func TestExplicitExitOverridesClaims(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		targetRef := new(int)
		const bound = "db.corp.example"
		labNet := pfx("10.60.0.0/16")
		matcher := exitMatcher{bound: map[string][]netip.Prefix{labPort: {labNet}}, match: func(in splitroute.MatchInput) (splitroute.Decision, bool) {
			if in.Domain == bound || labNet.Contains(in.IP) {
				if !in.DNS && in.Ingress == "" {
					t.Error("missing ingress")
				}
				return splitroute.Decision{Action: splitroute.Tunnel, Exit: labPort, Target: targetRef}, true
			}
			return splitroute.Decision{Action: splitroute.Tunnel}, true
		}}
		engine, sc := startDispatchEngine(t, splitroute.Settings{Exit: exitPort, DNS: splitroute.DNSFakeIP, Matcher: matcher})
		engine.SetOrder([]string{"home", labPort, exitPort})
		target := netip.MustParseAddrPort("192.0.2.20:443")
		resolve := func(context.Context, string, any) ([]netip.Addr, time.Duration, error) {
			return []netip.Addr{target.Addr()}, time.Minute, nil
		}
		labPackets, replies := make(chan []byte, 4), make(chan []byte, 4)
		exit := attachDispatchPort(t, engine, sc, splitroute.Port{Name: exitPort, OnInject: func(b []byte) { replies <- b }})
		home := attachDispatchPort(t, engine, sc, splitroute.Port{Name: "home", OnResolve: resolve,
			Claims: splitroute.Claims{Suffix: []string{corpSuffix}, Reach: []netip.Prefix{pfx("10.60.1.0/24")}}})
		lab := attachDispatchPort(t, engine, sc, splitroute.Port{Name: labPort, OnResolve: resolve,
			OnForward: func(b []byte, ref any) {
				if ref != targetRef {
					t.Error("forwarded target changed")
				}
				labPackets <- slices.Clone(b)
			}})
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
		if v, ref := lab.Outbound(tcp(netip.MustParseAddrPort("10.8.0.2:40001"), netip.MustParseAddrPort("10.60.9.9:443"))); v != splitroute.Pass || ref != targetRef {
			t.Fatal("local packet lost its target")
		}
		lab.Ack(splitroute.IPv4, splitroute.RouteReceipt{Generation: lab.Plan().Generation})
		if packetVerdict(exit.Outbound(query(bound, dnsx.TypeA))) != splitroute.Drop {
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
		if packetVerdict(exit.Outbound(tcp(src, netip.AddrPortFrom(fake, target.Port())))) != splitroute.Drop {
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
		if packetVerdict(exit.Outbound(tcp(src, netip.AddrPortFrom(fake, target.Port())))) != splitroute.Drop {
			t.Fatal("a closed port's flow passed")
		}
		synctest.Wait()
		if len(labPackets) != 0 {
			t.Fatal("a closed port received its flow")
		}
		if packetVerdict(exit.Outbound(query(bound, dnsx.TypeA))) != splitroute.Drop {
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

const (
	firstDomain  = "one.example"
	secondDomain = "two.example"
)

// Two names can share a remote endpoint and a local source port. Each
// reply must recover the name's own address and the original port.
func TestSharedDestination(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		e, sc := startDispatchEngine(t, splitroute.Settings{Exit: labPort, DNS: splitroute.DNSFakeIP, Matcher: exitMatcher{match: func(splitroute.MatchInput) (splitroute.Decision, bool) {
			return splitroute.Decision{Action: splitroute.Tunnel, Exit: labPort}, true
		}}})
		dst := netip.MustParseAddrPort("192.0.2.12:443")
		src := netip.MustParseAddrPort("10.0.0.2:65535")
		replies := make(chan []byte, 2)
		a := attachDispatchPort(t, e, sc, splitroute.Port{Name: labPort, OnInject: func(b []byte) { replies <- b }, OnResolve: func(context.Context, string, any) ([]netip.Addr, time.Duration, error) {
			return []netip.Addr{dst.Addr()}, time.Minute, nil
		}})
		for _, name := range []string{firstDomain, secondDomain} {
			fake := netip.AddrPortFrom(resolveFakeIP(t, a, replies, name), dst.Port())
			echo := echoPacket(src.Addr(), fake.Addr(), src.Port(), 8)
			if v, _ := a.Outbound(echo); v != splitroute.Pass || !a.CanForward(echo) {
				t.Fatal("echo request")
			}
			req, ok := pkt.ParseRouted(echo)
			if !ok || (req.Flow.Src == src) != (name == firstDomain) {
				t.Fatalf("echo ID %+v", req.Flow)
			}
			rep := echoPacket(dst.Addr(), src.Addr(), req.Flow.Src.Port(), 0)
			if a.Inbound(rep) != splitroute.Pass || !slices.Equal(rep, echoPacket(fake.Addr(), src.Addr(), src.Port(), 0)) {
				t.Fatal("echo reply")
			}
			for _, packet := range []func(netip.AddrPort, netip.AddrPort) []byte{tcp, func(from, to netip.AddrPort) []byte { return pkt.UDPPacket(from, to, []byte("data")) }} {
				b := packet(src, fake)
				if v, _ := a.Outbound(b); v != splitroute.Pass {
					t.Fatal("collision", name)
				}
				checkSums(t, b)
				f, _ := pkt.FlowOf(b)
				if f.Dst != dst || f.Src.Port() == 0 || (f.Src == src) != (name == firstDomain) {
					t.Fatalf("translated %+v", f)
				}
				icmp := pkt.Unreachable(b, pkt.NetworkUnreachable)
				if a.Inbound(icmp) != splitroute.Pass {
					t.Fatal("unreachable refused")
				}
				r, valid := pkt.ParseRouted(icmp)
				if !valid || r.Flow.Src != src || r.Flow.Dst != fake {
					t.Fatalf("unrestored quote %+v", r.Flow)
				}
				back := packet(dst, f.Src)
				if a.Inbound(back) != splitroute.Pass || !slices.Equal(back, packet(fake, src)) {
					t.Fatal("wrong reverse", name)
				}
			}
		}
	})
}

func echoPacket(src, dst netip.Addr, id uint16, typ byte) []byte {
	b := pkt.UDPPacket(netip.AddrPortFrom(src, 1), netip.AddrPortFrom(dst, 2), nil)
	clear(b[20:])
	b[9], b[10], b[11], b[20] = pkt.ProtoICMP, 0, 0, typ
	binary.BigEndian.PutUint16(b[10:], pkt.Checksum(b[:20], 0))
	binary.BigEndian.PutUint16(b[24:], id)
	binary.BigEndian.PutUint16(b[26:], 7)
	binary.BigEndian.PutUint16(b[22:], pkt.Checksum(b[20:], 0))
	return b
}

func TestFragmentTranslation(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		clk := timeshim.NewFake(time.Unix(1000, 0))
		done := make(chan struct{})
		hold := new(flowHolder)
		engine, sc := startEngine(t, splitroute.Config{Clock: clk, OnGuard: new(fakeGuard).callback(), Policy: splitroute.Settings{Exit: labPort, DNS: splitroute.DNSFakeIP, Matcher: exitMatcher{match: func(in splitroute.MatchInput) (splitroute.Decision, bool) {
			if !in.DNS && in.Port != 443 {
				return splitroute.Decision{Action: splitroute.Reject}, true
			}
			return splitroute.Decision{Action: splitroute.Tunnel, Exit: labPort, Target: hold, Done: done}, true
		}}}})
		replies := make(chan []byte, 2)
		dst := netip.MustParseAddrPort("192.0.2.12:443")
		src := netip.MustParseAddrPort("10.0.0.2:8000")
		a := attachDispatchPort(t, engine, sc, splitroute.Port{Name: labPort, OnInject: func(b []byte) { replies <- b }, OnResolve: func(context.Context, string, any) ([]netip.Addr, time.Duration, error) {
			return []netip.Addr{dst.Addr()}, time.Minute, nil
		}})
		fake := netip.AddrPortFrom(resolveFakeIP(t, a, replies, "flow.example"), 443)
		split := func(from, to netip.AddrPort, cut uint16) [][]byte {
			b := pkt.UDPPacket(from, to, make([]byte, 24))
			first, rest := slices.Clone(b[:cut]), slices.Concat(b[:20], b[cut:])
			for i, p := range [][]byte{first, rest} {
				binary.BigEndian.PutUint16(p[2:], []uint16{cut, 72 - cut}[i])
				binary.BigEndian.PutUint16(p[6:], []uint16{0x2000, (cut - 20) / 8}[i])
				clear(p[10:12])
				binary.BigEndian.PutUint16(p[10:], pkt.Checksum(p[:20], 0))
			}
			return [][]byte{first, rest}
		}
		parts := func(from, to netip.AddrPort) [][]byte { return split(from, to, 36) }
		packets := parts(src, fake)
		if v, _ := a.Outbound(slices.Clone(packets[1])); v != splitroute.Drop {
			t.Fatal("unknown tail")
		}
		for i, p := range packets {
			v, target := a.Outbound(p)
			if v != splitroute.Pass || target != hold || !a.CanForward(p) || !slices.Equal(p, parts(src, dst)[i]) {
				t.Fatalf("fragment %d outbound", i)
			}
		}
		lease := make(chan struct{})
		if !hold.life.Hold(lease) {
			t.Fatal("binding")
		}
		synctest.Wait()
		clk.Advance(splitroute.ConnIdleForTest + splitroute.SweepEveryForTest)
		synctest.Wait()
		for i, p := range parts(dst, src) {
			if a.Inbound(p) != splitroute.Pass || !slices.Equal(p, parts(fake, src)[i]) {
				t.Fatalf("fragment %d inbound", i)
			}
		}
		// The network may deliver the later ranges of a datagram in any order.
		whole := pkt.UDPPacket(dst, src, make([]byte, 24))
		for _, r := range [][2]uint16{{20, 28}, {44, 52}, {28, 44}} {
			p := slices.Concat(whole[:20], whole[r[0]:r[1]])
			var more uint16
			if r[1] != 52 {
				more = 0x2000
			}
			binary.BigEndian.PutUint16(p[2:], 20+r[1]-r[0])
			binary.BigEndian.PutUint16(p[4:], 7)
			binary.BigEndian.PutUint16(p[6:], more|(r[0]-20)/8)
			clear(p[10:12])
			binary.BigEndian.PutUint16(p[10:], pkt.Checksum(p[:20], 0))
			if a.Inbound(p) != splitroute.Pass || netip.AddrFrom4([4]byte(p[12:16])) != fake.Addr() {
				t.Fatalf("range %v refused", r)
			}
		}
		close(lease)
		if a.Inbound(pkt.UDPPacket(dst, src, nil)) != splitroute.Drop {
			t.Fatal("expired reverse")
		}
		old := parts(netip.AddrPortFrom(src.Addr(), 8001), fake)
		next := split(netip.AddrPortFrom(src.Addr(), 8002), fake, 44)
		for _, first := range [][]byte{old[0], next[0]} {
			if v, _ := a.Outbound(first); v != splitroute.Pass {
				t.Fatal("reused fragment identifier refused")
			}
		}
		if v, _ := a.Outbound(old[1]); v != splitroute.Drop {
			t.Fatal("previous datagram tail accepted")
		}
		if v, _ := a.Outbound(next[1]); v != splitroute.Pass || !a.CanForward(next[1]) {
			t.Fatal("new datagram tail refused")
		}
		again := parts(netip.AddrPortFrom(src.Addr(), 8003), fake)
		if v, _ := a.Outbound(again[0]); v != splitroute.Pass {
			t.Fatal("first fragment refused")
		}
		clk.Advance(30 * time.Second)
		if v, _ := a.Outbound(again[1]); v != splitroute.Drop {
			t.Fatal("fragment survived reassembly window")
		}
	})
}

type flowHolder struct{ life *splitroute.FlowLifetime }

func (h *flowHolder) BindFlow(f *splitroute.FlowLifetime) any { h.life = f; return h }

// At every publication the surviving names must agree on the treatment.
// Renewing one name cannot renew its siblings, even when they disagree.
func TestSharedRealAddress(t *testing.T) {
	t.Parallel()
	const (
		caseBuiltIn     = "builtIn"
		caseLocalSecond = "localSecond"
		caseDirectFirst = "directFirst"
		casePort        = "port"
		caseExpiry      = "expiry"
	)
	for _, scenario := range []string{"same", caseLocalSecond, caseDirectFirst, "different", "three", "policyChange", "allLocal", caseExpiry, "concurrent", caseBuiltIn, casePort} {
		t.Run(scenario, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				clk := timeshim.NewFake(time.Unix(1000, 0))
				east, west := make(chan struct{}), make(chan struct{})
				policy := func(other string) splitroute.Settings {
					if scenario == caseBuiltIn {
						return splitroute.Settings{DNS: splitroute.DNSReal, Rules: []string{"DOMAIN,one.example,tunnel", "DOMAIN,two.example,direct"}}
					}
					return splitroute.Settings{Exit: labPort, DNS: splitroute.DNSReal, Matcher: exitMatcher{match: func(in splitroute.MatchInput) (splitroute.Decision, bool) {
						if in.Domain == "" {
							return splitroute.Decision{Action: splitroute.Reject}, true
						}
						if other == "local" || in.Domain == secondDomain && (scenario == caseLocalSecond || scenario == caseDirectFirst) {
							return splitroute.Decision{Action: splitroute.Direct}, true
						}
						if scenario == casePort {
							if in.DNS {
								return splitroute.Decision{Deferred: true, Exit: labPort}, true
							}
							choose := east
							if in.Domain == secondDomain && in.Port == 443 {
								choose = west
							}
							return splitroute.Decision{Action: splitroute.Tunnel, Exit: labPort, Target: choose}, true
						}
						done := east
						if in.Domain == other {
							done = west
						}
						return splitroute.Decision{Action: splitroute.Tunnel, Exit: labPort, Target: done, Done: done}, true
					}}}
				}
				diff := ""
				if scenario == "different" || scenario == caseExpiry {
					diff = secondDomain
				}
				engine, sc := startEngine(t, splitroute.Config{Clock: clk, OnGuard: new(fakeGuard).callback(), Policy: policy(diff), OnLocal: func(context.Context, string) ([]netip.Addr, time.Duration, error) {
					return []netip.Addr{netip.MustParseAddr("192.0.2.12")}, time.Minute, nil
				}})
				replies := make(chan []byte, 8)
				dst := netip.MustParseAddrPort("192.0.2.12:443")
				src := netip.MustParseAddrPort("10.0.0.2:8000")
				a := attachDispatchPort(t, engine, sc, splitroute.Port{Name: labPort, OnInject: func(b []byte) { replies <- b }, OnResolve: func(context.Context, string, any) ([]netip.Addr, time.Duration, error) {
					return []netip.Addr{dst.Addr()}, time.Minute, nil
				}})
				ack := func() {
					synctest.Wait()
					a.Ack(splitroute.IPv4, splitroute.RouteReceipt{Generation: a.Plan().Generation})
					synctest.Wait()
				}
				ask := func(count int, names ...string) {
					t.Helper()
					for _, name := range names {
						a.Outbound(query(name, dnsx.TypeA))
					}
					ack()
					if len(replies) != len(names) {
						t.Fatalf("%v: got %d responses", names, len(replies))
					}
					for range names {
						_, _, q, _ := pkt.UDPPayload(<-replies)
						_, addrs, ok := dnsAnswers(q)
						if !ok || len(addrs) != count || count == 1 && addrs[0] != dst.Addr() {
							t.Errorf("%v: got %v, want %d records", names, addrs, count)
						}
					}
				}
				check := func(want any) {
					t.Helper()
					verdict, target := a.Outbound(tcp(src, dst))
					if want == nil && verdict != splitroute.Drop || want != nil && (verdict != splitroute.Pass || target != want) {
						t.Errorf("packet verdict %v, target %v want %v", verdict, target, want)
					}
					skipped := strings.Join(engine.RuleStatus().Skipped, " ")
					conflict := strings.Contains(skipped, "share an address") && strings.Contains(skipped, "different rules")
					if conflict != (want == nil) {
						t.Errorf("conflict status %q", skipped)
					}
				}
				if scenario == "concurrent" {
					ask(1, firstDomain, secondDomain, firstDomain)
					check(east)
					return
				}
				if scenario == caseDirectFirst {
					ask(1, secondDomain)
					ask(0, firstDomain)
					check(nil)
					return
				}
				ask(1, firstDomain)
				if scenario == caseBuiltIn {
					ask(0, secondDomain)
					check(nil)
					return
				}
				check(east)
				if scenario == casePort {
					ask(1, secondDomain)
					check(nil)
					return
				}
				if scenario == caseLocalSecond {
					ask(0, secondDomain)
					check(nil)
					return
				}
				if scenario == caseExpiry {
					clk.Advance(time.Minute)
					synctest.Wait()
				}
				if diff != "" {
					ask(0, secondDomain)
					check(nil)
				} else {
					ask(1, secondDomain)
					check(east)
				}
				switch scenario {
				case "three":
					ask(1, "third.example")
					check(east)
				case "allLocal":
					if err := engine.SetPolicy(policy("local")); err != nil {
						t.Fatal(err)
					}
					ack()
					ask(1, firstDomain, secondDomain)
					if slices.Contains(a.Plan().Extra, netip.PrefixFrom(dst.Addr(), 32)) {
						t.Fatal("direct names kept the previous tunnel route")
					}
				case "policyChange":
					for _, name := range []string{secondDomain, ""} {
						if err := engine.SetPolicy(policy(name)); err != nil {
							t.Fatal(err)
						}
						ack()
						if name != "" {
							check(nil)
							ask(0, firstDomain)
						} else {
							check(east)
							ask(1, secondDomain)
						}
					}
				case caseExpiry:
					clk.Advance(splitroute.HostLifeForTest - time.Minute)
					synctest.Wait()
					check(west)
					ask(1, secondDomain)
				}
			})
		})
	}
}
