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
			sc := lifecycle.New(t.Context(), lifecycle.CancelOnError())
			t.Cleanup(func() { sc.Close(nil); <-sc.Finished() })
			m, err := splitroute.New(splitroute.Config{Policy: splitroute.Settings{DNS: splitroute.DNSReal, Exit: "egress", Rules: []string{"MATCH,reject"}},
				OnListenTCP: func(ctx context.Context) (net.Listener, error) { return (&net.ListenConfig{}).Listen(ctx, "tcp", ":0") },
			})
			if err != nil {
				t.Fatal(err)
			}
			if opErr := m.Start(sc, splitroute.StartOptions{}); opErr != nil {
				t.Fatal(opErr)
			}
			injected := make(chan []byte, 2)
			port, err := m.Attach(sc, splitroute.Port{Name: "egress",
				OnInject: func(b []byte) { injected <- b },
			})
			if err != nil {
				t.Fatal(err)
			}
			from, to := netip.MustParseAddrPort(test.from), netip.MustParseAddrPort(test.to)
			checkTCPRedirect(t, m, port, injected, from, to)
		})
	}
}

func checkTCPRedirect(t *testing.T, m *splitroute.Engine, port *splitroute.Attachment, injected <-chan []byte, from, to netip.AddrPort) {
	t.Helper()
	family := splitroute.IPv4
	if from.Addr().Is6() {
		family = splitroute.IPv6
	}
	port.Ack(family, splitroute.RouteReceipt{Generation: port.Plan().Generation})
	var syn []byte
	if family == splitroute.IPv4 {
		syn = tcp(from, to)
	} else {
		syn = tcp6(from.Addr(), to.Addr())
		h := syn[40:]
		binary.BigEndian.PutUint16(h[2:], to.Port())
		binary.BigEndian.PutUint16(h[16:], pkt.Checksum(h, pkt.Pseudo6(from.Addr(), to.Addr(), 6, len(h))))
	}
	if got := port.Outbound(syn); got != splitroute.Drop {
		t.Fatal("TCP DNS left interception")
	}
	var translated []byte
	select {
	case translated = <-injected:
	case <-time.After(5 * time.Second):
		t.Fatal("SYN did not reach the local listener path")
	}
	listener := splitroute.TCPListenerForTest(m, family)
	f, ok := pkt.ParseRouted(translated)
	if !ok || f.Flow.Src.Addr() != listener.Addr() || f.Flow.Dst.Addr() != from.Addr() || f.Flow.Dst.Port() != listener.Port() {
		t.Fatalf("TCP SYN translated to %+v, valid=%v", f, ok)
	}
	checkTranslatedTCPQuery(t, m, port, f.Flow)
}

func checkTranslatedTCPQuery(t *testing.T, m *splitroute.Engine, port *splitroute.Attachment, f pkt.Flow) {
	t.Helper()
	h := splitroute.AcceptTCPForTest(m, tcpTestPeer{local: net.TCPAddrFromAddrPort(f.Dst), remote: net.TCPAddrFromAddrPort(f.Src)})
	if h == nil {
		t.Fatal("translated flow was refused")
	}
	q, err := dnsx.NewQuery(dnsx.Question{Name: "blocked.example", Type: dnsx.TypeA})
	if err != nil {
		t.Fatal(err)
	}
	r, ok := h(q)
	if !ok || len(r) < dnsx.HeaderLen || dnsx.RCode(r[3]&15) != dnsx.RCodeNXDomain {
		t.Fatalf("policy response %x", r)
	}
	port.Close()
	if r, _ = h(q); r != nil {
		t.Fatal("closed attachment answered TCP DNS")
	}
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
