package splitroute

import (
	"context"
	"net/netip"
	"slices"
	"time"
)

// Plan describes device routes and DNS servers. Transport peers must be
// excluded from device routes and permitted by the egress guard. Generation
// is zero for an unselected attachment, which must withdraw its plan routes.
// DNS contains the unique addresses from Settings.DNSEndpoints in first-use order.
type Plan struct {
	Include        []netip.Prefix
	Exclude        []netip.Prefix
	Extra          []netip.Prefix
	DNS            []netip.Addr
	TransportPeers []netip.AddrPort
	Generation     uint64
	Global         bool
	LANTunnel      bool
}

// Active reports whether the plan routes traffic into the device.
func (p Plan) Active() bool { return p.Global || len(p.Include)+len(p.Extra) > 0 }

// Routes returns the tunnel routes in the plan.
func (p Plan) Routes() []netip.Prefix {
	var routes []netip.Prefix
	if p.Global {
		routes = []netip.Prefix{netip.PrefixFrom(netip.IPv4Unspecified(), 0), netip.PrefixFrom(netip.IPv6Unspecified(), 0)}
	} else {
		routes = slices.Clone(p.Include)
	}
	for _, extra := range p.Extra {
		if !slices.Contains(routes, extra) {
			routes = append(routes, extra)
		}
	}
	return routes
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
type ResolveFunc func(context.Context, string) ([]netip.Addr, time.Duration, error)

// Port connects an attachment to a packet device and its route installer.
// Watch for plans and push per-family RouteReceipts through Attachment.Ack,
// including when readiness or verification is lost. Acknowledge the generation
// that was read back. For Plan.Generation == 0, remove the plan routes and
// report zero generation. Verified routes can remain in use across changes
// that leave them intact. Publish loss as soon as a verified route is lost.
// Engine state locks are released before invoking the callbacks below.
type Port struct {
	OnResolve ResolveFunc
	// OnInject writes a packet back into the device from an attachment worker.
	// Calls may overlap. Queued packet rewrites are dropped if the device falls behind.
	OnInject func([]byte)
	// OnLoop reports route withdrawal from an attachment worker.
	// It must return promptly and must not wait for the attachment to close.
	OnLoop func(error)
	Name   string
	ID     int64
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
