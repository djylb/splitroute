package splitroute

import (
	"net/netip"
	"reflect"
	"slices"
	"time"
)

// SharedAddressConflict is reported while names sharing a real address
// require different routing decisions.
const SharedAddressConflict = "domains share an address but have different rules"

// HostNameLimit means a protected answer could not be verified within
// the engine-wide budget for real address associations.
const HostNameLimit = "DNS name limit reached, cannot verify routing for a protected address"

type hostName struct {
	until    time.Time
	name     string
	decision Decision
}

// Each change publishes a new snapshot. The entries are immutable, so
// matchers can read them outside the lock. Only DNS writers and reply
// validation use the index, always under the engine lock.
type hostNames struct {
	index          map[string]int
	transport      *transportCache
	entries        []hostName
	representative int
	conflict       bool
}

// Most names have no transport conditions. Allocate a small direct-mapped
// cache only when needed. The snapshot scopes it to this policy epoch,
// owner and exact set of names. Collisions only cause a fresh comparison.
type transportCache struct {
	slots    [8]transportMatch
	conflict bool
}

type transportMatch struct {
	decision Decision
	port     uint16
	protocol uint8
	valid    bool
}

func (r hostRoute) count() int {
	if r.names == nil {
		return 0
	}
	return len(r.names.entries)
}

func (n *hostNames) first() hostName { return n.entries[n.representative] }

func appendName(r *hostRoute, h hostName) {
	n := r.names
	if n == nil {
		n = &hostNames{index: make(map[string]int)}
		r.names = n
		r.until = h.until
	}
	if h.until.Before(r.until) {
		r.until = h.until
	}
	if h.decision.Deferred {
		if n.transport == nil {
			n.transport = new(transportCache)
		}
	} else if len(n.entries) > 0 {
		ref := n.first()
		if ref.decision.Deferred {
			n.representative = len(n.entries)
		} else if !sameTreatment(ref.decision, h.decision) {
			n.conflict = true
		}
	}
	n.index[h.name] = len(n.entries)
	n.entries = append(n.entries, h)
}

func sameTreatment(a, b Decision) bool {
	if a.Action != b.Action || a.Exit != b.Exit || a.Deferred != b.Deferred || a.Done != b.Done {
		return false
	}
	if a.Target == nil || b.Target == nil {
		return a.Target == nil && b.Target == nil
	}
	// An opaque value need not be comparable. Its authorization channel
	// can identify the same target without comparing its contents.
	if !reflect.ValueOf(a.Target).Comparable() {
		return a.Done != nil
	}
	return a.Target == b.Target
}

func (r hostRoute) agrees(d Decision) bool {
	return r.names != nil && !r.names.conflict && r.names.transport == nil && !d.Deferred && sameTreatment(r.names.first().decision, d)
}

func (r hostRoute) nameIndex(name string) (int, bool) {
	if r.names == nil {
		return 0, false
	}
	i, ok := r.names.index[name]
	return i, ok
}

func (r hostRoute) conflicts(now time.Time) bool {
	return r.names.conflict || now.Before(r.directUntil)
}

func (r hostRoute) permits(name string, d Decision, now time.Time) bool {
	if r.names == nil || r.conflicts(now) || !now.Before(r.until) {
		return false
	}
	i, ok := r.names.index[name]
	if !ok {
		return r.agrees(d)
	}
	h := r.names.entries[i]
	return !closed(h.decision.Done) && !h.decision.denied()
}

// The budget counts associations, not addresses. A matching overflow
// answer can share the existing route without storing another string.
// Never evict an unrelated live name or infer a deferred decision.
func (m *Engine) recordHost(r *hostRoute, name string, d Decision, now time.Time) bool {
	h := hostName{decision: d, name: name, until: now.Add(hostLife)}
	if i, ok := r.nameIndex(name); ok {
		n := r.names
		if n.entries[i].until.Equal(h.until) && sameTreatment(n.entries[i].decision, d) {
			return true
		}
		r.names = nil
		for j, old := range n.entries {
			if j != i {
				appendName(r, old)
			}
		}
		appendName(r, h)
		return true
	}
	if m.hostCount >= m.maxHosts {
		if !r.agrees(d) {
			m.hostLimited = true
			return false
		}
		// Keep the representative route alive for the returned answer.
		ref := r.names.first()
		return m.recordHost(r, ref.name, ref.decision, now)
	}
	if r.names != nil {
		// Only append beyond the published prefix. Readers never inspect
		// the index outside the lock.
		next := *r.names
		if next.transport != nil {
			next.transport = new(transportCache)
		}
		r.names = &next
	}
	appendName(r, h)
	m.hostCount++
	return true
}

func (m *Engine) deleteHostLocked(ip netip.Addr) {
	m.hostCount -= m.hosts[ip].count()
	if m.hostCount < m.maxHosts {
		m.hostLimited = false
	}
	delete(m.hosts, ip)
}

// Publish a refreshed set and only invalidate plans if a route left.
func (m *Engine) publishHostLocked(ip netip.Addr, r hostRoute) hostRoute {
	m.hostCount += r.count() - m.hosts[ip].count()
	if m.hostCount < m.maxHosts {
		m.hostLimited = false
	}
	if r.owner != nil && (r.names == nil || r.agrees(Decision{Action: Direct})) {
		r.owner, r.generation, r.floor = nil, 0, 0
		m.changedLocked()
	}
	if r.names == nil {
		delete(m.hosts, ip)
		return hostRoute{}
	}
	m.hosts[ip] = r
	return r
}

func (m *Engine) expireHostLocked(ip netip.Addr, r hostRoute, now time.Time) hostRoute {
	if r.names == nil || now.Before(r.until) {
		return r
	}
	names := r.names
	r.names = nil
	for _, h := range names.entries {
		if now.Before(h.until) {
			appendName(&r, h)
		}
	}
	return m.publishHostLocked(ip, r)
}

// Refresh after a policy publication outside the engine lock. Concurrent
// expiry, replacement or withdrawal wins over the old snapshot.
func (m *Engine) realHostLocked(ip netip.Addr, now time.Time) hostRoute {
	r := m.expireHostLocked(ip, m.hosts[ip], now)
	if r.names == nil || r.epoch == m.epoch {
		return r
	}
	p := dnsPolicy{matcher: m.rules.matcher, epoch: m.epoch, external: m.set.Matcher != nil}
	m.mu.Unlock()
	next := r
	next.epoch, next.names = p.epoch, nil
	for _, h := range r.names.entries {
		h.decision = p.match(h.name, ip)
		appendName(&next, h)
	}
	m.mu.Lock()
	if m.epoch != p.epoch || m.hosts[ip] != r {
		return m.hosts[ip]
	}
	return m.publishHostLocked(ip, next)
}

// Direct answers need no route or receipt. Retain them when possible
// to detect a subsequent protected answer for the same address.
func (m *Engine) directHosts(ips []netip.Addr, epoch uint64, name string) []netip.Addr {
	now := m.clock.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.DeleteFunc(ips, func(ip netip.Addr) bool {
		r := m.realHostLocked(ip, now)
		if epoch != m.epoch {
			return true
		}
		if m.hostCount >= m.maxHosts {
			// Direct DNS remains available at capacity. Never send its
			// packets to an existing protected destination by mistake.
			if r.owner != nil {
				r.directUntil = now.Add(hostLife)
				m.hosts[ip] = r
			}
			return false
		}
		d := Decision{Action: Direct}
		if !m.recordHost(&r, name, d, now) {
			return false
		}
		r.epoch = epoch
		m.hosts[ip] = r
		return !r.permits(name, d, now)
	})
}

func (m *Engine) sharedConflictLocked(now time.Time) bool {
	var stale []netip.Addr
	for ip, r := range m.hosts {
		if r.epoch != m.epoch {
			stale = append(stale, ip)
			continue
		}
		m.expireHostLocked(ip, r, now)
	}
	for _, ip := range stale {
		m.realHostLocked(ip, now)
	}
	for _, r := range m.hosts {
		if r.conflicts(now) || r.names.transport != nil && r.names.transport.conflict {
			return true
		}
	}
	return false
}

// Evaluate a transport-dependent address once per cache key. A conflict
// rejects just this key. Other ports and protocols remain independent.
func (m *Engine) transportLocked(r hostRoute, in MatchInput, matcher Matcher) Decision {
	c := r.names.transport
	slot := &c.slots[(int(in.Port)^int(in.Protocol))%len(c.slots)]
	if slot.valid && slot.port == in.Port && slot.protocol == in.Protocol {
		return slot.decision
	}
	m.mu.Unlock()
	var result Decision
	conflict := false
	for i, h := range r.names.entries {
		in.Domain = h.name
		d, _ := matcher.Match(in)
		if i != 0 && !sameTreatment(result, d) {
			conflict = true
			break
		}
		result = d
	}
	m.mu.Lock()
	if m.hosts[in.IP] != r || m.epoch != r.epoch {
		return Decision{Action: Reject}
	}
	if conflict {
		c.conflict = true
		result = Decision{Action: Reject}
	}
	*slot = transportMatch{decision: result, port: in.Port, protocol: in.Protocol, valid: true}
	return result
}
