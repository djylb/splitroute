package splitroute

import (
	"context"
	"net/netip"
	"slices"
	"time"

	"github.com/djylb/tunx/pkt"
)

// Plan describes device routes and DNS servers. Transport peers must be
// excluded from device routes and permitted by the egress guard. Generation
// is zero when an attachment must withdraw its plan routes.
// DNS contains the unique addresses from Settings.DNSEndpoints in first-use order.
type Plan struct {
	Include []netip.Prefix
	Reach   []netip.Prefix
	// Bound are the prefixes that rules bind to this port by name. A
	// destination in them goes to this port ahead of every other claim,
	// unless a longer Bound prefix of another port covers it.
	Bound          []netip.Prefix
	Exclude        []netip.Prefix
	Extra          []netip.Prefix
	DNS            []netip.Addr
	TransportPeers []netip.AddrPort
	Generation     uint64
	Global         bool
	LANTunnel      bool
}

// Active reports whether the plan routes traffic into the device.
func (p Plan) Active() bool {
	return p.Global || len(p.Include)+len(p.Reach)+len(p.Bound)+len(p.Extra) > 0
}

// Routes returns the tunnel routes in the plan.
func (p Plan) Routes() []netip.Prefix {
	routes := slices.Concat(p.Include, p.Reach, p.Bound, p.Extra)
	if p.Global {
		routes = append([]netip.Prefix{netip.PrefixFrom(netip.IPv4Unspecified(), 0), netip.PrefixFrom(netip.IPv6Unspecified(), 0)}, routes...)
	}
	return uniquePrefixes(routes)
}

// DevicePlan combines the logical plans of ports on one device at one
// generation. The owner applies the result once and reports its readback
// generation to each of the participating ports.
func (m *Engine) DevicePlan(ports ...*Attachment) Plan {
	m.mu.Lock()
	defer m.mu.Unlock()
	var p Plan
	for _, a := range ports {
		if a == nil || a.m != m {
			continue
		}
		next := m.planLocked(a)
		p.Generation = max(p.Generation, next.Generation)
		p.Global = p.Global || next.Global
		p.LANTunnel = p.LANTunnel || next.LANTunnel
		p.Include = append(p.Include, next.Include...)
		p.Reach = append(p.Reach, next.Reach...)
		p.Bound = append(p.Bound, next.Bound...)
		p.Extra = append(p.Extra, next.Extra...)
		p.Exclude = append(p.Exclude, next.Exclude...)
		p.DNS = append(p.DNS, next.DNS...)
		p.TransportPeers = append(p.TransportPeers, next.TransportPeers...)
	}
	p.Include = uniquePrefixes(p.Include)
	p.Reach = uniquePrefixes(p.Reach)
	p.Bound = uniquePrefixes(p.Bound)
	p.Extra = uniquePrefixes(p.Extra)
	p.Exclude = uniquePrefixes(p.Exclude)
	p.DNS = unique(p.DNS)
	p.TransportPeers = unique(p.TransportPeers)
	return p
}

func uniquePrefixes(prefixes []netip.Prefix) []netip.Prefix {
	for i, p := range prefixes {
		prefixes[i] = p.Masked()
	}
	return unique(prefixes)
}

func unique[T comparable](values []T) []T {
	seen := make(map[T]struct{}, len(values))
	out := values[:0]
	for _, value := range values {
		if _, ok := seen[value]; !ok {
			out = append(out, value)
			seen[value] = struct{}{}
		}
	}
	return out
}

// Family identifies an IP address family.
type Family uint8

// Route address families.
const (
	IPv4 Family = 4
	IPv6 Family = 6
)

// RouteReceipt reports a device family's live readiness. Generation is the
// nonzero Plan.Generation whose routes and transport exceptions were installed
// and verified by readback. Zero Generation withdraws route verification.
// Ready can report device reachability without verified plan routes. A verified
// generation also implies reachability. Err reports a failure and withdraws
// both. ValidUntil, when nonzero, expires the entire receipt at that time.
type RouteReceipt struct {
	ValidUntil time.Time
	Err        error
	Generation uint64
	Ready      bool
}

func (r RouteReceipt) live(now time.Time) bool {
	return r.Err == nil && (r.ValidUntil.IsZero() || now.Before(r.ValidUntil))
}

// Verdict is the action for an outbound packet.
type Verdict uint8

// Outbound packet verdicts.
const (
	Pass Verdict = iota
	Drop
)

// ResolveFunc resolves a name and returns addresses and their upstream TTL.
// A net.DNSError with IsNotFound answers that the name does not exist.
type ResolveFunc func(context.Context, string) ([]netip.Addr, time.Duration, error)

// ExchangeFunc sends one DNS query message and returns the whole response,
// whose ID and question must be those of the query. It retries a truncated
// response over TCP itself and must not keep or change the query.
type ExchangeFunc func(ctx context.Context, query []byte, target any) ([]byte, error)

// Port connects an attachment to a packet device and its route installer.
// Watch for plans and push per-family RouteReceipts through Attachment.Ack,
// including when readiness or verification is lost. Acknowledge the generation
// that was read back. For Plan.Generation == 0, remove the plan routes and
// report zero generation. Verified routes can remain in use across changes
// that leave them intact. Publish loss as soon as a verified route is lost.
// Engine state locks are released before invoking the callbacks below.
type Port struct {
	// OnForward sends translated packets from another port or a deferred lookup.
	// It must enqueue or send promptly and borrow the packet only for the call.
	OnForward func(packet []byte, target any)
	// OnSource selects a local address on this port for a redirected packet.
	// Omit it when the ports share all local addresses.
	OnSource func(netip.Addr) netip.Addr
	// OnResolve and OnExchange must use the supplied Target when present.
	OnResolve func(ctx context.Context, name string, target any) ([]netip.Addr, time.Duration, error)
	// OnExchange answers questions for other records than addresses where
	// OnResolve answers those for addresses. Only the records of the answer
	// are passed on, without addresses: a client asks for them on its own, so
	// that they are mapped and routed. A failure is SERVFAIL. Without it these
	// questions get an empty answer.
	OnExchange ExchangeFunc
	// OnInject writes a packet back into the device from an attachment worker.
	// Calls may overlap. Queued packet rewrites are dropped if the device falls behind.
	OnInject func([]byte)
	// IsTransport identifies the port's own outbound sockets by flow. It
	// must return promptly. Other traffic to a transport peer is rejected.
	// If nil, any packet to a peer is treated as transport reentry.
	IsTransport func(pkt.Flow) bool
	// OnLoop reports route withdrawal from an attachment worker.
	// It must return promptly and must not wait for the attachment to close.
	OnLoop func(error)
	// Declaration is the host name used with SetOrder. If empty, Name is used.
	Declaration string
	Name        string
	Claims      Claims
	ID          int64
}

// Claims are a port's local includes and its authorized prefixes and DNS suffixes.
type Claims struct {
	Include []netip.Prefix
	Reach   []netip.Prefix
	Suffix  []string
}

// GuardOptions configure DNS capture and the kill switch.
type GuardOptions struct {
	Block bool
}

// Guard maintains DNS capture even when the selected device is down.
// SetBlock replaces only the blocking state. Close is idempotent and can
// be retried if it fails.
type Guard interface {
	SetBlock(options GuardOptions) error
	Close() error
}

// CursorStore persists restart reservations keyed by the masked pool prefix.
// Return a zero address and nil for a missing record. A valid address marks
// the first address eligible for allocation after a restart. A load failure
// prevents activation of the pool. The store must durably replace the record
// on successful SaveCursor. The engine serializes calls, including background
// saves, and stops allocating fresh addresses at an unsaved reservation
// boundary. Retain records for prefixes that may be selected again.
type CursorStore interface {
	LoadCursor(pool netip.Prefix) (netip.Addr, error)
	SaveCursor(pool netip.Prefix, cursor netip.Addr) error
}

// SetClaims replaces the attachment's authorization. Withdrawn suffixes
// invalidate their mappings before the new plan is published.
func (a *Attachment) SetClaims(claims Claims) {
	claims = cloneClaims(claims)
	m := a.m
	m.mu.Lock()
	defer m.mu.Unlock()
	if !a.attached || slices.Equal(a.claims.Include, claims.Include) &&
		slices.Equal(a.claims.Reach, claims.Reach) && slices.Equal(a.claims.Suffix, claims.Suffix) {
		return
	}
	a.claims = claims
	if m.pool != nil && m.dnsOwner == nil {
		for _, e := range m.pool.byName {
			if e.owner == a && e.claimed {
				owner, claimed := m.dnsOwnerLocked(e.name, "", dnsBinding{}, false)
				if !claimed || owner != a {
					m.pool.retire(e)
				}
			}
		}
	}
	m.changeBaseLocked()
}

func cloneClaims(claims Claims) Claims {
	claims.Include = uniquePrefixes(slices.Clone(claims.Include))
	claims.Reach = uniquePrefixes(slices.Clone(claims.Reach))
	claims.Suffix = slices.Clone(claims.Suffix)
	for i, suffix := range claims.Suffix {
		claims.Suffix[i] = canonicalName(suffix)
	}
	claims.Suffix = unique(slices.DeleteFunc(claims.Suffix, func(s string) bool { return s == "" }))
	return claims
}

// Select chooses the port for a destination read from a shared device.
// Pass the ports that share that device. For equal prefixes the host order
// is decisive. The port with a default route handles otherwise uncovered IPs.
func (m *Engine) Select(dst netip.Addr, ports ...*Attachment) *Attachment {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.isExcludedLocked(dst) {
		return nil
	}
	if m.pool != nil && m.pool.pool.Contains(dst) {
		// A pool route selects the device ingress. Outbound translates and
		// delivers only to the owner recorded in the mapping.
		if slices.Contains(ports, m.cur) {
			return m.cur
		}
		return nil
	}
	if a := m.boundLocked(dst, ports); a != nil {
		return a
	}
	var winner *Attachment
	longest := -1
	if owner := m.hosts[dst].owner; owner != nil && owner.liveLocked() && slices.Contains(ports, owner) {
		winner, longest = owner, dst.BitLen()
	}
	for _, a := range ports {
		if a == nil || a.m != m || !a.liveLocked() {
			continue
		}
		for _, prefixes := range [][]netip.Prefix{a.plan.Reach, a.plan.Include, a.plan.Extra} {
			for _, p := range prefixes {
				if p.Contains(dst) && (p.Bits() > longest || p.Bits() == longest && m.beforeLocked(a, winner)) {
					winner, longest = a, p.Bits()
				}
			}
		}
	}
	if winner == nil && m.cur != nil && slices.Contains(ports, m.cur) &&
		m.cur.plan.Global {
		return m.cur
	}
	return winner
}

// boundLocked is the port with the longest Bound prefix holding dst.
func (m *Engine) boundLocked(dst netip.Addr, ports []*Attachment) *Attachment {
	var winner *Attachment
	longest := -1
	for _, a := range ports {
		if a == nil || a.m != m || !a.liveLocked() {
			continue
		}
		for _, p := range a.plan.Bound {
			if p.Contains(dst) && (p.Bits() > longest || p.Bits() == longest && m.beforeLocked(a, winner)) {
				winner, longest = a, p.Bits()
			}
		}
	}
	return winner
}

func (m *Engine) isExcludedLocked(dst netip.Addr) bool {
	if _, peer := m.peerIPs[dst.Unmap()]; peer ||
		slices.ContainsFunc(m.set.Exclude, func(p netip.Prefix) bool { return p.Contains(dst) }) {
		return true
	}
	if len(m.rules.exclude) == 0 {
		return false
	}
	if rules := m.rules.builtin; rules != nil {
		// The compiled table preserves first-match order with longest-prefix
		// lookup. A later broad Direct range can contain an earlier, more
		// specific Tunnel or Reject range; flattening exclusions loses that.
		action, matched := rules.IP(dst)
		return matched && action == Direct
	}
	return slices.ContainsFunc(m.rules.exclude, func(p netip.Prefix) bool { return p.Contains(dst) })
}
