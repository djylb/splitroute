package splitroute

import (
	"context"
	"encoding/binary"
	"net/netip"
	"slices"
	"sync/atomic"
	"time"

	"github.com/djylb/dnsx"
	"github.com/djylb/tunx/pkt"
)

// FlowTarget optionally scopes a target to one translated flow. The
// returned reference is passed to Outbound or OnForward for this mapping.
type FlowTarget interface {
	BindFlow(lifetime *FlowLifetime) any
}

// FlowLifetime keeps a translation alive for the sender's admission.
type FlowLifetime struct {
	done   atomic.Pointer[<-chan struct{}]
	domain string
}

// Domain returns the original question for admission checks after a
// policy change. The sender must then revoke any disallowed admissions.
func (f *FlowLifetime) Domain() string { return f.domain }

// Hold replaces the translation's default idle timeout with the lifetime
// of its first admission, including across policy updates in the same
// pool. Closing done invalidates both directions.
func (f *FlowLifetime) Hold(done <-chan struct{}) bool {
	if f.done.Load() == nil {
		f.install(done)
	}
	return *f.done.Load() == done && !closed(done)
}

func (f *FlowLifetime) install(done <-chan struct{}) { f.done.CompareAndSwap(nil, &done) }

func closed(c <-chan struct{}) bool {
	select {
	case <-c:
		return true
	default:
		return false
	}
}

func (v *connVal) live() bool {
	d := v.lifetime.done.Load()
	return !closed(v.done) && (d == nil || !closed(*d))
}

// Preserve the port unless the reply tuple would be ambiguous. A stale
// reverse entry stays reserved until swept, even if its forward row left.
func (m *Engine) availablePort(k *connKey) bool {
	if m.conns[*k] == nil {
		return true
	}
	if k.proto != pkt.ProtoTCP && k.proto != pkt.ProtoUDP && k.proto != pkt.ProtoICMP {
		return false
	}
	port := k.local.Port()
	for range 65535 {
		port++
		if port == 0 {
			port = 1
		}
		k.local = netip.AddrPortFrom(k.local.Addr(), port)
		if m.conns[*k] == nil {
			return true
		}
	}
	return false
}

// Update just the changed word in the transport checksum. The remaining
// payload may be in other fragments. Zero UDP checksums stay disabled.
func rewritePort(b []byte, proto byte, dst bool, old, next uint16) bool {
	if old == next {
		return true
	}
	const (
		udpChecksum  = 6
		tcpChecksum  = 16
		echoID       = 4
		echoChecksum = 2
	)
	t := pkt.Transport(b, pkt.Frame{IP: uint8(IPv4)})
	if !t.OK || !t.First {
		return false
	}
	port, sum := t.Off, t.Off+udpChecksum
	if dst {
		port += 2
	}
	switch proto {
	case pkt.ProtoTCP:
		sum = t.Off + tcpChecksum
	case pkt.ProtoICMP:
		port, sum = t.Off+echoID, t.Off+echoChecksum
	}
	if len(b) < sum+2 || len(b) < port+2 {
		return false
	}
	binary.BigEndian.PutUint16(b[port:], next)
	c := binary.BigEndian.Uint16(b[sum:])
	if c == 0 && proto == pkt.ProtoUDP {
		return true
	}
	c = pkt.Checksum(nil, uint32(^c)+uint32(^old)+uint32(next))
	if c == 0 && proto == pkt.ProtoUDP {
		c = 0xffff
	}
	binary.BigEndian.PutUint16(b[sum:], c)
	return true
}

type lateAnswer struct {
	expires time.Time
	ip      netip.Addr
	queue   []latePacket
}

type latePacket struct {
	ingress *Attachment
	key     connKey
	local   netip.Addr
	data    []byte
	serial  uint64
}

// Only the first packet for a name and authorization starts a lookup.
// The DNS concurrency budget also bounds the number of held packets.
func (a *Attachment) latePacket(b []byte, key connKey, local netip.Addr, e *fakeEntry, epoch, floor, serial uint64, d Decision) (Verdict, any) {
	m := a.m
	now := m.clock.Now()
	m.mu.Lock()
	if !a.currentLocked(epoch) || d.Done == nil || closed(d.Done) || !e.authorized() || m.pool == nil || m.pool.byName[e.name] != e || e.owner.end.OnForward == nil {
		m.mu.Unlock()
		return Drop, nil
	}
	if !m.bindFragment(b, a, key, serial, d, now) {
		m.mu.Unlock()
		return Drop, nil
	}
	if e.answers == nil {
		e.answers = make(map[<-chan struct{}]*lateAnswer)
	}
	answer := e.answers[d.Done]
	if answer == nil {
		for done := range e.answers {
			if closed(done) {
				delete(e.answers, done)
			}
		}
		answer = new(lateAnswer)
		e.answers[d.Done] = answer
	}
	if now.Before(answer.expires) {
		ip := answer.ip
		m.mu.Unlock()
		return a.forwardFake(b, key, ip, local, e, nil, epoch, floor, serial, d)
	}
	select {
	case m.sem <- struct{}{}:
	default:
		m.mu.Unlock()
		return Drop, nil
	}
	answer.queue = append(answer.queue, latePacket{ingress: a, data: slices.Clone(b), key: key, local: local, serial: serial})
	start := len(answer.queue) == 1
	m.mu.Unlock()
	if start {
		err := e.owner.sc.Go("splitroute.resolve", func(ctx context.Context) error {
			ips, ttl, code := e.owner.resolveExit(ctx, e.name, d)
			if code != dnsx.RCodeOK {
				ips = nil
			}
			e.owner.finishLookup(e, answer, epoch, floor, d, ips, ttl)
			return nil
		})
		if err != nil {
			e.owner.finishLookup(e, answer, epoch, floor, d, nil, 0)
		}
	}
	return Drop, nil
}

func (a *Attachment) finishLookup(e *fakeEntry, answer *lateAnswer, epoch, floor uint64, d Decision, ips []netip.Addr, ttl time.Duration) {
	m := a.m
	now := m.clock.Now()
	m.mu.Lock()
	var ip netip.Addr
	if a.currentLocked(epoch) && m.pool != nil && m.pool.byName[e.name] == e && e.authorized() && !closed(d.Done) && a.routeFloor[0] == floor && a.routedLocked(IPv4, now) {
		for _, candidate := range ips {
			if dst := candidate.Unmap(); dst.Is4() && !a.isPeerLocked(dst) {
				ip = dst
				answer.ip, answer.expires = ip, now.Add(ttl)
				break
			}
		}
	}
	held := answer.queue
	answer.queue = nil
	m.mu.Unlock()
	for _, p := range held {
		<-m.sem
		if !ip.IsValid() {
			continue
		}
		m.mu.Lock()
		pinned := m.forward[p.key]
		m.mu.Unlock()
		if v, target := p.ingress.forwardFake(p.data, p.key, ip, p.local, e, pinned, epoch, floor, p.serial, d); v == Pass {
			a.end.OnForward(p.data, target)
		}
	}
}

// Echo requests use the identifier as the local port. Sequence numbers
// can vary within a flow. An ICMP error quotes the outbound tuple.
func outboundKey(a *Attachment, b []byte, f pkt.Flow) (connKey, bool) {
	if f.Proto == pkt.ProtoICMP {
		r, ok := pkt.ParseRouted(b)
		if !ok || r.EchoReply || r.Quote != nil {
			return connKey{}, false
		}
		f.Src = r.Flow.Src
	}
	return connKey{owner: a, proto: f.Proto, local: f.Src, remote: f.Dst}, true
}

func replyKey(a *Attachment, b []byte, f pkt.Flow) (connKey, []byte, bool) {
	if f.Proto == pkt.ProtoICMP {
		r, ok := pkt.ParseRouted(b)
		if !ok || r.Quote == nil && !r.EchoReply {
			return connKey{}, nil, false
		}
		if r.Quote != nil {
			q := r.Flow
			if q.Proto == pkt.ProtoICMP {
				q.Dst = netip.AddrPortFrom(q.Dst.Addr(), 0)
			}
			return connKey{owner: a, proto: q.Proto, local: q.Src, remote: q.Dst}, r.Quote, true
		}
		f.Dst = r.Flow.Dst
	}
	return connKey{owner: a, proto: f.Proto, local: f.Dst, remote: f.Src}, nil, true
}

func (v *connVal) restore(b, quote []byte, f pkt.Flow, tail bool) bool {
	local, fake := v.key.local, v.entry.addr
	if quote != nil {
		// A short TCP quote has ports but no checksum field.
		if v.key.proto == pkt.ProtoTCP && len(quote) < 38 {
			binary.BigEndian.PutUint16(quote[20:], local.Port())
		} else if !rewritePort(quote, v.key.proto, false, v.reverse.local.Port(), local.Port()) {
			return false
		}
		return pkt.RewriteAddr(quote, true, fake) &&
			(f.Src.Addr() != v.reverse.remote.Addr() || pkt.RewriteAddr(b, false, fake)) &&
			pkt.RewriteRouted(b, pkt.Routed{Quote: quote}, true, local.Addr(), local.Addr())
	}
	return (tail || rewritePort(b, f.Proto, true, v.reverse.local.Port(), local.Port())) && pkt.RewriteAddr(b, false, fake) &&
		(local.Addr() == f.Dst.Addr() || pkt.RewriteAddr(b, true, local.Addr()))
}

// A datagram index only recovers the first fragment's tuple. The flow
// and its lifetime remain in the ordinary translation maps. Callers
// deliver fragments in offset order and discard overlap before admission.
type fragmentID struct {
	owner    *Attachment
	src, dst netip.Addr
	id       uint16
	proto    byte
}

const reassemblyTime = 30 * time.Second

type fragmentRef struct {
	other    fragmentID
	until    time.Time
	key      connKey
	decision Decision
	serial   uint64
	next     int
}

func fragment(b []byte, a *Attachment, src, dst netip.Addr) (fragmentID, bool, bool) {
	if !src.Is4() || len(b) < 20 || b[6]&0x3f == 0 && b[7] == 0 {
		return fragmentID{}, false, false
	}
	return fragmentID{a, src, dst, binary.BigEndian.Uint16(b[4:]), b[9]}, true, b[6]&0x1f != 0 || b[7] != 0
}

// A new first fragment supersedes both views of a reused identifier.
// The serial also fences packets waiting on asynchronous resolution.
func (m *Engine) replaceFragment(id fragmentID, ref fragmentRef) bool {
	if m.fragments == nil {
		m.fragments = make(map[fragmentID]fragmentRef)
	}
	if old, ok := m.fragments[id]; ok {
		if old.other.owner != nil {
			delete(m.fragments, old.other)
		}
	} else if len(m.fragments) >= maxHosts {
		return false
	}
	m.fragments[id] = ref
	return true
}

func fragmentSize(b []byte) int { const ihlMask = 0x0f; return len(b) - int(b[0]&ihlMask)*4 }

func (m *Engine) remember(id fragmentID, b []byte, key connKey, d Decision, now time.Time) bool {
	m.fragmentSerial++
	return m.replaceFragment(id, fragmentRef{key: key, decision: d, until: now.Add(reassemblyTime), serial: m.fragmentSerial, next: fragmentSize(b)})
}

func (m *Engine) bindFragment(b []byte, a *Attachment, key connKey, serial uint64, d Decision, now time.Time) bool {
	if serial == 0 {
		return true
	}
	id, _, tail := fragment(b, a, key.local.Addr(), key.remote.Addr())
	r := m.fragments[id]
	if r.serial != serial || !now.Before(r.until) {
		return false
	}
	if !tail {
		r.decision = d
		m.fragments[id] = r
	}
	return true
}

func (m *Engine) sentFragment(id, sent fragmentID, key connKey) bool {
	original := m.fragments[id]
	ref := original
	ref.key, ref.other = key, id
	if !m.replaceFragment(sent, ref) {
		return false
	}
	original.other = sent
	m.fragments[id] = original
	return true
}

// A tail carries no ports. Going out, the local stack sends the ranges in
// order, and only the next one belongs to the current datagram. Coming in,
// the network may reorder them, so consume is false as it is for CanForward.
func (m *Engine) fragmentKey(id fragmentID, b []byte, now time.Time, consume bool) (fragmentRef, bool) {
	r, ok := m.fragments[id]
	const offsetMask, offsetUnit = 0x1fff, 8
	offset := int(binary.BigEndian.Uint16(b[6:])&offsetMask) * offsetUnit
	if !ok || !now.Before(r.until) || closed(r.decision.Done) || r.decision.denied() || consume && offset != r.next || !consume && offset < r.next {
		return fragmentRef{}, false
	}
	if consume {
		r.next += fragmentSize(b)
		if b[6]&0x20 == 0 {
			r.next = -1
		}
		m.fragments[id] = r
	}
	return r, true
}

// Recover the original ports before matching a non-initial fragment.
func (a *Attachment) originalLocked(b []byte, f pkt.Flow, now time.Time) (connKey, Decision, uint64, bool, bool) {
	id, frag, tail := fragment(b, a, f.Src.Addr(), f.Dst.Addr())
	if tail {
		ref, ok := a.m.fragmentKey(id, b, now, true)
		return ref.key, ref.decision, ref.serial, true, ok
	}
	key, ok := outboundKey(a, b, f)
	if !ok || !frag {
		return key, Decision{}, 0, false, ok
	}
	ok = a.m.remember(id, b, key, Decision{Action: Reject}, now)
	return key, Decision{}, a.m.fragments[id].serial, false, ok
}
