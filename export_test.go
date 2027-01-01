package splitroute

import (
	"context"
	"net"
	"net/netip"
	"time"

	"github.com/djylb/dnsx"
)

const (
	FakeReuseForTest   = fakeReuse
	FakeReserveForTest = fakeReserve
	HostLifeForTest    = hostLife
	SweepEveryForTest  = sweepEvery
	RealTTLForTest     = realTTL
	MinTTLForTest      = minTTL
	MaxTTLForTest      = maxTTL
	ConnIdleForTest    = connIdle
)

func ClampTTLForTest(d time.Duration) time.Duration { return clampTTL(d) }

func AcceptTCPForTest(m *Engine, conn net.Conn) dnsx.Handler { return m.acceptTCP(conn) }

func AdvanceForTest(a *Attachment, f Family, generation uint64) { a.advance(f, generation) }

func RouteHostsForTest(ctx context.Context, a *Attachment, addresses []netip.Addr, epoch uint64) ([]netip.Addr, uint64) {
	return a.routeHosts(ctx, addresses, epoch, "", 0, Decision{})
}

type FakePoolForTest struct{ pool *fakePool }

func NewFakePoolForTest(prefix netip.Prefix) FakePoolForTest {
	return FakePoolForTest{pool: newFakePool(prefix)}
}

func (p FakePoolForTest) Lookup(name string, now time.Time) netip.Addr {
	if e := p.pool.lookup(name, now); e != nil {
		return e.addr
	}
	return netip.Addr{}
}

func (p FakePoolForTest) Get(addr netip.Addr, now time.Time) (string, bool) {
	e := p.pool.get(addr, now)
	if e == nil {
		return "", false
	}
	return e.name, true
}

func (p FakePoolForTest) Has(name string) bool { return p.pool.byName[name] != nil }
func (p FakePoolForTest) Size() int            { return p.pool.size() }

func AllocateFakeForTest(m *Engine, name string, now time.Time) netip.Addr {
	m.mu.Lock()
	p := m.pool
	e := p.lookup(name, now)
	want := p.want
	m.mu.Unlock()
	if e == nil {
		return netip.Addr{}
	}
	if want.IsValid() {
		m.saveFake(p, want)
	}
	return e.addr
}

func FakeMappingForTest(m *Engine, name string) (netip.Addr, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e := m.pool.byName[name]
	if e == nil {
		return netip.Addr{}, false
	}
	return e.real, true
}

func CompiledRulesForTest(m *Engine) *Rules {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.rules.builtin
}

func EpochForTest(m *Engine) uint64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.epoch
}

func TCPListenerForTest(m *Engine, f Family) netip.AddrPort {
	m.mu.Lock()
	defer m.mu.Unlock()
	return netip.AddrPortFrom(m.tcpSource(f), m.tcp.port)
}

type TCPPortsForTest struct{ state tcpState }

func NewTCPPortsForTest(nextIPv4 uint32) *TCPPortsForTest {
	return &TCPPortsForTest{state: tcpState{next: [2]uint32{nextIPv4}, reverse: make(map[netip.AddrPort]*tcpFlow)}}
}

func (t *TCPPortsForTest) Take(f Family) uint16 { return t.state.takePort(f) }

func (t *TCPPortsForTest) Add(key netip.AddrPort, now time.Time) {
	t.state.reverse[key] = &tcpFlow{used: now}
}

func (t *TCPPortsForTest) Expire(now time.Time) { t.state.expire(now) }
