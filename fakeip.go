package splitroute

import (
	"container/list"
	"net/netip"
	"time"
)

// FakeTTL is the ttl of fake-ip answers: short, so a client asks again
// soon and a mapping that is reused after a long idle time is not still
// cached by clients.
const FakeTTL = 10 * time.Second

// fakeReuse is the idle time after which a mapping may be reused for
// another name when the pool is full: well beyond FakeTTL.
const fakeReuse = 10 * FakeTTL

// fakeEntry is one name ↔ fake address mapping and the exit side's
// address for it (invalid until resolved).
type fakeEntry struct {
	done          <-chan struct{}
	answers       map[<-chan struct{}]*lateAnswer
	owner         *Attachment
	binding       <-chan struct{}
	addr          netip.Addr
	real          netip.Addr
	expires       time.Time // the exit side's answer holds until then
	used          time.Time // last DNS answer or packet
	elem          *list.Element
	resolving     *fakePending
	name          string
	flows         int
	claimed, late bool
}

// fakePool hands out the fake addresses of a pool: a name
// keeps its address while it is used; when every address is taken, the
// least recently used mapping idle for fakeReuse is reused, so the
// pool's size bounds the mappings held. Not safe for concurrent use (the
// module's lock).
type fakePool struct {
	dns  netip.Addr // the DNS address: never handed out
	next netip.Addr // the next never-used address; invalid when used up
	// mark is how far the cursor is saved: a restart starts there,
	// so addresses applications may still cache from the last run are
	// not handed out again; invalid: not saved (no state). want is a mark
	// asked for and not yet saved.
	mark, want netip.Addr
	byName     map[string]*fakeEntry
	byAddr     map[netip.Addr]*fakeEntry
	lru        *list.List // front: most recently used
	pool       netip.Prefix
}

func newFakePool(pool netip.Prefix) *fakePool {
	pool = pool.Masked()
	dns := pool.Addr().Next()
	return &fakePool{pool: pool, dns: dns, next: dns.Next(), byName: map[string]*fakeEntry{},
		byAddr: map[netip.Addr]*fakeEntry{}, lru: list.New()}
}

// lookup is the mapping of name, allocated when new; nil when the pool
// is exhausted (every mapping used within fakeReuse).
func (p *fakePool) lookup(name string, now time.Time) *fakeEntry {
	if e := p.byName[name]; e != nil {
		p.touch(e, now)
		return e
	}
	var a netip.Addr
	switch {
	case p.next.IsValid() && p.pool.Contains(p.next.Next()):
		if p.mark.IsValid() && !p.next.Less(p.mark) {
			p.reserve()
			return nil
		}
		// The last address of the range is its broadcast address.
		a, p.next = p.next, p.next.Next()
	default:
		a = p.reuseAddress(now)
		if !a.IsValid() {
			return nil
		}
	}
	p.reserve()
	e := &fakeEntry{name: name, addr: a, used: now}
	e.elem = p.lru.PushFront(e)
	p.byName[name], p.byAddr[a] = e, e
	return e
}

// reuseAddress evicts the least recently used idle mapping, if any.
func (p *fakePool) reuseAddress(now time.Time) netip.Addr {
	for b := p.lru.Back(); b != nil; b = b.Prev() {
		old, ok := b.Value.(*fakeEntry)
		if !ok {
			panic("splitroute: unexpected fake-IP LRU entry")
		}
		if old.flows > 0 || old.resolving != nil {
			continue
		}
		if now.Sub(old.used) < fakeReuse {
			break
		}
		p.lru.Remove(b)
		if p.byName[old.name] == old {
			delete(p.byName, old.name)
		}
		delete(p.byAddr, old.addr)
		return old.addr
	}
	return netip.Addr{}
}

// get is the mapping of a fake address; nil when none.
func (p *fakePool) get(a netip.Addr, now time.Time) *fakeEntry {
	e := p.byAddr[a]
	if e != nil {
		p.touch(e, now)
	}
	return e
}

func (p *fakePool) touch(e *fakeEntry, now time.Time) {
	e.used = now
	p.lru.MoveToFront(e.elem)
}

// size is the number of mappings held.
func (p *fakePool) size() int { return len(p.byAddr) }

// fakeReserve is how many addresses the saved cursor runs ahead: a new
// mark is asked for once less than half of it is left, so the cursor
// never passes a saved mark while the saves succeed.
const fakeReserve = 1024

// ahead is the address n past a, stopping at the pool's broadcast address.
func (p *fakePool) ahead(a netip.Addr, n int) netip.Addr {
	for i := 0; i < n && p.pool.Contains(a.Next()); i++ {
		a = a.Next()
	}
	return a
}

// reserve asks for the next mark when the cursor nears the saved one
// (only with a saved mark: state kept).
func (p *fakePool) reserve() {
	if !p.mark.IsValid() || p.want.IsValid() || !p.next.IsValid() {
		return
	}
	const reserveThreshold = fakeReserve / 2
	if p.ahead(p.next, reserveThreshold).Less(p.mark) {
		return // more than half of the reserve left
	}
	if w := p.ahead(p.mark, fakeReserve); w != p.mark {
		p.want = w
	}
}

// resume starts the cursor at mark, the saved one of an earlier run of
// the same pool (the addresses before it may still be cached by
// applications), and returns the first mark to save before any address
// is handed out.
func (p *fakePool) resume(mark netip.Addr) netip.Addr {
	if mark.IsValid() && p.pool.Contains(mark) && p.next.IsValid() && p.next.Less(mark) {
		p.next = mark
	}
	if !p.next.IsValid() {
		return netip.Addr{}
	}
	p.mark = p.next // nothing at or past next is handed out yet
	return p.ahead(p.next, fakeReserve)
}

// saved records that mark is saved.
func (p *fakePool) saved(mark netip.Addr) {
	if p.mark.IsValid() && p.mark.Less(mark) {
		p.mark = mark
	}
	if p.want == mark {
		p.want = netip.Addr{}
	}
}

// retire leaves the old address unavailable for reuse until its cache
// and reverse flows age out.
func (p *fakePool) retire(e *fakeEntry) {
	if e.owner != nil {
		e.owner.fwdState.Store(nil)
	}
	delete(p.byName, e.name)
	e.real = netip.Addr{}
}

func (m *Engine) revokeFakeLocked(owner *Attachment) {
	if m.pool == nil {
		return
	}
	for _, e := range m.pool.byName {
		if e.owner == owner {
			m.pool.retire(e)
		}
	}
	for _, v := range m.forward {
		if v.ingress == owner || v.entry.owner == owner {
			m.removeForwardLocked(v)
		}
	}
}

func (m *Engine) removeForwardLocked(v *connVal) {
	v.entry.owner.fwdState.Store(nil)
	delete(m.forward, v.key)
}

func (e *fakeEntry) authorized() bool {
	select {
	case <-e.done:
		return false
	case <-e.binding:
		return false
	default:
		return true
	}
}
