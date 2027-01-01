package splitroute_test

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/djylb/dnsx"
	"github.com/djylb/lifecycle"
	"github.com/djylb/tunx/pkt"

	"github.com/djylb/splitroute"
)

type tcpTestPeer struct {
	net.Conn
	local, remote *net.TCPAddr
}

func (p tcpTestPeer) LocalAddr() net.Addr  { return p.local }
func (p tcpTestPeer) RemoteAddr() net.Addr { return p.remote }

func TestTCPDNSRedirectBothFamilies(t *testing.T) {
	t.Parallel()
	for _, test := range []struct{ name, from, to string }{
		{"ipv4", "10.8.0.2:40000", "203.0.113.1:53"},
		{"ipv6", "[fd00::2]:40000", "[2001:db8::1]:53"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			m, port, injected := newTCPDNSTest(t, splitroute.Config{
				Policy:  splitroute.Settings{Exit: egressPort, Rules: []string{rejectAll}},
				OnGuard: new(fakeGuard).callback(),
			})
			from, to := netip.MustParseAddrPort(test.from), netip.MustParseAddrPort(test.to)
			h := checkTCPRedirect(t, m, port, injected, from, to)
			port.Close()
			if r, _ := h(dnsQuery("blocked.example", dnsx.TypeA)); r != nil {
				t.Fatal("closed attachment answered TCP DNS")
			}
		})
	}
}

func TestTCPDNSConfiguredEndpoints(t *testing.T) {
	t.Parallel()
	parse := netip.MustParseAddrPort
	from4, from6 := parse("10.8.0.2:40000"), parse("[fd00::2]:40000")
	to4, to6 := parse("198.18.0.1:5353"), parse("[2001:db8::1]:15353")
	started, release := make(chan struct{}), make(chan struct{})
	policy := splitroute.Settings{DNS: splitroute.DNSReal, DNSListen: []netip.AddrPort{to4, to6}, Rules: []string{rejectAll}}
	m, port, injected := newTCPDNSTest(t, splitroute.Config{Policy: policy,
		OnQuery: func(q []byte) ([]byte, bool) {
			x, _, _ := dnsx.ParseQuery(q)
			if x.Name != "pending.example" {
				return nil, false
			}
			close(started)
			select {
			case <-release:
			case <-t.Context().Done():
			}
			return dnsx.Reply(x, dnsx.RCodeNXDomain, nil), true
		},
	})
	if got, _ := port.Outbound(tcp(from4, parse("198.18.0.1:53"))); got != splitroute.Pass {
		t.Fatalf("unconfigured TCP port verdict = %v", got)
	}
	checkTCPRedirect(t, m, port, injected, from4, to4)
	h := checkTCPRedirect(t, m, port, injected, from6, to6)

	finished := make(chan []byte, 1)
	go func() {
		r, _ := h(dnsQuery("pending.example", dnsx.TypeA))
		finished <- r
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("TCP query did not reach the resolver")
	}
	next := parse("[2001:db8::1]:15354")
	policy.DNSListen[1] = next
	err := m.SetPolicy(policy)
	close(release)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case r := <-finished:
		if r != nil {
			t.Fatalf("stale TCP reply: %x", r)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("TCP query did not finish")
	}
	if got, _ := port.Outbound(tcpDNSSegment(from6, to6, 0x02)); got != splitroute.Pass {
		t.Fatalf("removed TCP endpoint verdict = %v", got)
	}
	checkTCPRedirect(t, m, port, injected, from6, next)
}

func newTCPDNSTest(t *testing.T, cfg splitroute.Config) (*splitroute.Engine, *splitroute.Attachment, <-chan []byte) {
	t.Helper()
	return newTCPDNSPort(t, cfg, nil)
}

func newTCPDNSPort(t *testing.T, cfg splitroute.Config, exchange splitroute.ExchangeFunc) (*splitroute.Engine, *splitroute.Attachment, <-chan []byte) {
	t.Helper()
	sc := lifecycle.New(t.Context(), lifecycle.CancelOnError())
	t.Cleanup(func() { sc.Close(nil); <-sc.Finished() })
	cfg.OnListenTCP = func(ctx context.Context) (net.Listener, error) {
		return (&net.ListenConfig{}).Listen(ctx, "tcp", ":0")
	}
	m, err := splitroute.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err = m.Start(sc, splitroute.StartOptions{}); err != nil {
		t.Fatal(err)
	}
	injected := make(chan []byte, 2)
	port, err := m.Attach(sc, splitroute.Port{Name: egressPort, OnExchange: exchange, OnInject: func(b []byte) { injected <- b }})
	if err != nil {
		t.Fatal(err)
	}
	return m, port, injected
}

func tcpDNSSegment(from, to netip.AddrPort, flags byte) []byte {
	if from.Addr().Is4() {
		return tcp4Segment(from, to, flags)
	}
	b := tcp6(from.Addr(), to.Addr())
	h := b[40:]
	binary.BigEndian.PutUint16(h, from.Port())
	binary.BigEndian.PutUint16(h[2:], to.Port())
	h[13] = flags
	binary.BigEndian.PutUint16(h[16:], pkt.Checksum(h, pkt.Pseudo6(from.Addr(), to.Addr(), pkt.ProtoTCP, len(h))))
	return b
}

func nextTCPInjection(t *testing.T, injected <-chan []byte) []byte {
	t.Helper()
	select {
	case b := <-injected:
		return b
	case <-time.After(5 * time.Second):
		t.Fatal("no translated TCP segment")
		return nil
	}
}

func checkTCPRedirect(t *testing.T, m *splitroute.Engine, port *splitroute.Attachment, injected <-chan []byte, from, to netip.AddrPort) dnsx.Handler {
	t.Helper()
	family := splitroute.IPv4
	if from.Addr().Is6() {
		family = splitroute.IPv6
	}
	port.Ack(family, splitroute.RouteReceipt{Generation: port.Plan().Generation})
	if got, _ := port.Outbound(tcpDNSSegment(from, to, 0x02)); got != splitroute.Drop {
		t.Fatal("TCP DNS left interception")
	}
	listener := splitroute.TCPListenerForTest(m, family)
	f, ok := pkt.ParseRouted(nextTCPInjection(t, injected))
	if !ok || f.Flow.Src.Addr() != listener.Addr() || f.Flow.Dst.Addr() != from.Addr() || f.Flow.Dst.Port() != listener.Port() {
		t.Fatalf("TCP SYN translated to %+v, valid=%v", f, ok)
	}
	if got, _ := port.Outbound(tcpDNSSegment(f.Flow.Dst, f.Flow.Src, 0x12)); got != splitroute.Drop {
		t.Fatal("local listener reply left interception")
	}
	reversed, ok := pkt.FlowOf(nextTCPInjection(t, injected))
	if !ok || reversed.Src != to || reversed.Dst != from {
		t.Fatalf("TCP reply translated to %+v, want %v to %v", reversed, to, from)
	}
	return checkTranslatedTCPQuery(t, m, f.Flow)
}

func checkTranslatedTCPQuery(t *testing.T, m *splitroute.Engine, f pkt.Flow) dnsx.Handler {
	t.Helper()
	h := splitroute.AcceptTCPForTest(m, tcpTestPeer{local: net.TCPAddrFromAddrPort(f.Dst), remote: net.TCPAddrFromAddrPort(f.Src)})
	if h == nil {
		t.Fatal("translated flow was refused")
	}
	r, ok := h(dnsQuery("blocked.example", dnsx.TypeA))
	if !ok || len(r) < dnsx.HeaderLen || dnsx.RCode(r[3]&15) != dnsx.RCodeNXDomain {
		t.Fatalf("policy response %x", r)
	}
	return h
}

func TestTCPPeerPortsReuseAndExhaustion(t *testing.T) {
	t.Parallel()
	now := time.Unix(1000, 0)
	state := splitroute.NewTCPPortsForTest(65535)
	last := state.Take(splitroute.IPv4)
	if last != 65535 || state.Take(splitroute.IPv4) != 0 || state.Take(splitroute.IPv6) != 1024 {
		t.Fatal("TCP peer port bounds or family isolation")
	}
	key := netip.AddrPortFrom(addr("198.18.0.1"), last)
	state.Add(key, now)
	state.Expire(now.Add(splitroute.ConnIdleForTest))
	if got := state.Take(splitroute.IPv4); got != last {
		t.Fatalf("recycled port = %d", got)
	}
}
