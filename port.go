package splitroute

import (
	"context"
	"net/netip"
	"slices"
	"time"
)

// Plan describes device routes and DNS servers. Transport peers must be
// excluded from device routes and permitted by the egress guard.
type Plan struct {
	Version        uint64
	Include        []netip.Prefix
	Exclude        []netip.Prefix
	Extra          []netip.Prefix
	DNS            []netip.Addr
	TransportPeers []netip.AddrPort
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

const (
	IPv4 Family = 4
	IPv6 Family = 6
)

// RouteReceipt identifies the installed and read-back generation.
// Err describes a failed attempt; zero Generation means no verified route.
type RouteReceipt struct {
	Err        error
	Generation uint64
}

// Verdict is the action for an outbound packet.
type Verdict uint8

const (
	Pass Verdict = iota
	Drop
)

// ResolveFunc resolves a name and returns addresses and their upstream TTL.
type ResolveFunc func(context.Context, string) ([]netip.Addr, time.Duration, error)

// Port connects an attachment to a packet device and its route installer.
// OnReadback must report live state, including loss of readiness. Callbacks
// must not call back into the engine, and OnInject must return promptly.
type Port struct {
	OnReady    func(Family) bool
	OnReadback func(Family) RouteReceipt
	OnResolve  ResolveFunc
	OnInject   func([]byte)
	OnLoop     func(error)
	Name       string
	ID         int64
}

// GuardOptions configure DNS capture and the kill switch.
type GuardOptions struct {
	Block bool
}

// Guard maintains DNS capture even when the selected device is down.
type Guard interface {
	SetBlock(GuardOptions) error
	Close() error
}

// CursorStore persists the restart reservation of a fake address pool.
type CursorStore interface {
	LoadCursor(netip.Prefix) (netip.Addr, error)
	SaveCursor(netip.Prefix, netip.Addr) error
}
