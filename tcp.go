package splitroute

import (
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/djylb/dnsx"
	"github.com/djylb/lifecycle"
	"github.com/djylb/tunx/pkt"
)

// The operating system handles TCP. A client SYN is injected as a
// synthetic peer connecting to our wildcard listener. The peer host
// route returns the kernel's TCP segments to our packet hook.
type tcpState struct {
	forward map[pkt.Flow]*tcpFlow
	reverse map[netip.AddrPort]*tcpFlow
	port    uint16
	next    uint16
}

type tcpFlow struct {
	used     time.Time
	original pkt.Flow
	peer     netip.AddrPort
	owner    *Attachment
	epoch    uint64
}

func (m *Engine) tcpSource(f Family) netip.Addr {
	if f == IPv4 {
		return m.set.DNSAddr()
	}
	return netip.AddrFrom16([16]byte{0xfd, 0x73, 0x72, 0x64, 0x6e, 0x73, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1})
}

func (m *Engine) startTCP(sc *lifecycle.Scope) error {
	ln, err := m.listenTCP(sc.Context())
	if err != nil {
		return fmt.Errorf("splitroute: TCP DNS listener: %w", err)
	}
	addr, err := netip.ParseAddrPort(ln.Addr().String())
	if err != nil || addr.Port() == 0 || !addr.Addr().IsUnspecified() {
		_ = ln.Close()
		return fmt.Errorf("splitroute: TCP DNS listener must have a wildcard address and nonzero port")
	}
	server, err := dnsx.Start(dnsx.ServerConfig{Scope: sc, Clock: m.clock, TCP: ln, OnTCPQuery: m.acceptTCP})
	if err != nil {
		return fmt.Errorf("splitroute: %w", err)
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return server.Close()
	}
	m.tcpServer = server
	m.tcp = tcpState{port: addr.Port(), forward: make(map[pkt.Flow]*tcpFlow), reverse: make(map[netip.AddrPort]*tcpFlow)}
	m.mu.Unlock()
	return nil
}

func (m *Engine) stopTCP() error {
	m.mu.Lock()
	server := m.tcpServer
	m.tcpServer = nil
	m.tcp = tcpState{}
	m.mu.Unlock()
	if server == nil {
		return nil
	}
	return server.Close()
}

func (m *Engine) acceptTCP(c net.Conn) dnsx.Handler {
	remote, err := netip.ParseAddrPort(c.RemoteAddr().String())
	if err != nil {
		return nil
	}
	remote = netip.AddrPortFrom(remote.Addr().Unmap(), remote.Port())
	local, err := netip.ParseAddrPort(c.LocalAddr().String())
	if err != nil {
		return nil
	}
	m.mu.Lock()
	flow := m.tcp.reverse[remote]
	valid := flow != nil && flow.original.Src.Addr() == local.Addr().Unmap() && flow.owner.currentLocked(flow.epoch)
	m.mu.Unlock()
	if !valid {
		return nil
	}
	return func(q []byte) ([]byte, bool) {
		select {
		case m.sem <- struct{}{}:
			defer func() { <-m.sem }()
		default:
			return nil, true
		}
		a := flow.owner
		response := a.answer(q, flow.epoch)
		m.mu.Lock()
		valid := a.responseValidLocked(flow.epoch, response) && m.tcp.reverse[remote] == flow
		m.mu.Unlock()
		if !valid {
			return nil, true
		}
		return response.data, true
	}
}

func (a *Attachment) tcpRedirectLocked(b []byte, f pkt.Flow, now time.Time) bool {
	m := a.m
	if m.tcp.port == 0 || !a.routedLocked(f.Dst.Addr().Is6()) {
		return false
	}
	r, ok := pkt.ParseRouted(b)
	if !ok || r.Quote != nil {
		return false
	}
	entry := m.tcp.forward[f]
	if entry == nil || entry.epoch != m.epoch || entry.owner != a {
		if !r.TCPStart {
			return false
		}
		var peer netip.AddrPort
		source := m.tcpSource(family(f.Src.Addr().Is6()))
		for range 65535 - 1023 {
			if m.tcp.next < 1024 {
				m.tcp.next = 1024
			}
			candidate := netip.AddrPortFrom(source, m.tcp.next)
			m.tcp.next++
			if m.tcp.reverse[candidate] == nil {
				peer = candidate
				break
			}
		}
		if !peer.IsValid() {
			return false
		}
		entry = &tcpFlow{original: f, peer: peer, owner: a, epoch: m.epoch}
		m.tcp.forward[f], m.tcp.reverse[peer] = entry, entry
	}
	entry.used = now
	return pkt.RewriteTCP(b, r, entry.peer, netip.AddrPortFrom(f.Src.Addr(), m.tcp.port))
}

func (a *Attachment) tcpReplyLocked(b []byte, f pkt.Flow) bool {
	m := a.m
	entry := m.tcp.reverse[f.Dst]
	if entry == nil || entry.owner != a || entry.epoch != m.epoch ||
		f.Src.Addr() != entry.original.Src.Addr() {
		return false
	}
	r, ok := pkt.ParseRouted(b)
	if !ok || r.Quote != nil {
		return false
	}
	entry.used = m.clock.Now()
	return pkt.RewriteTCP(b, r, entry.original.Dst, entry.original.Src)
}

func (t *tcpState) expire(now time.Time) {
	for key, entry := range t.reverse {
		if now.Sub(entry.used) < connIdle {
			continue
		}
		delete(t.reverse, key)
		if t.forward[entry.original] == entry {
			delete(t.forward, entry.original)
		}
	}
}
