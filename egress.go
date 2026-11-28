package splitroute

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
)

var (
	// ErrRefused lets a resolver return DNS REFUSED.
	ErrRefused = errors.New("splitroute: DNS resolution refused")
	// ErrNoGuard indicates that the platform has no egress protection.
	ErrNoGuard = errors.New("splitroute: egress guard unavailable")
	// ErrNoPort means a requested egress port is absent.
	ErrNoPort = errors.New("splitroute: egress port not found")
	// ErrLoop reports detected transport or packet reentry.
	ErrLoop = errors.New("splitroute: routing loop")
)

// Choice overrides the configured egress. Its zero value follows policy.
type Choice struct {
	Use string
	Off bool
}

const (
	ExitOff       = "off"
	ExitUp        = "up"
	ExitLost      = "lost"
	ExitUnguarded = "unguarded"
)

// ExitEnd describes one attached port.
type ExitEnd struct {
	Name              string
	ID                int64
	IPv4, IPv6, InUse bool
}

// Exits reports the selected egress and its effective protection.
type Exits struct {
	Items                   []ExitEnd
	Use, From, State, Guard string
	KillSwitch              bool
}

// EgressOptions configure an egress selection.
type EgressOptions struct {
	Choice       Choice
	ValidateOnly bool
}

// SetEgress changes the selected egress and reconciles its guard.
func (m *Engine) SetEgress(opts EgressOptions) (Exits, error) {
	c := opts.Choice
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return Exits{}, fmt.Errorf("splitroute: engine closed")
	}
	if c.Off && c.Use != "" {
		m.mu.Unlock()
		return Exits{}, &FieldError{Field: "choice", Err: errors.New("cannot disable and select a port")}
	}
	if c.Use != "" {
		if m.guardF == nil {
			m.mu.Unlock()
			return Exits{}, ErrNoGuard
		}
		if !slices.ContainsFunc(m.ends, func(a *Attachment) bool { return a.end.Name == c.Use && a.ctx.Err() == nil }) {
			m.mu.Unlock()
			return Exits{}, fmt.Errorf("%w: %q", ErrNoPort, c.Use)
		}
	}
	if opts.ValidateOnly {
		out := m.exitsLocked()
		m.mu.Unlock()
		return out, nil
	}
	if m.choice != c {
		m.choice = c
		m.invalidateLocked()
		m.reselectLocked()
	}
	m.mu.Unlock()
	m.syncGuard()
	return m.Exits(), nil
}

// Exits reports the current egress and the available ports.
func (m *Engine) Exits() Exits {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.exitsLocked()
}

func (m *Engine) exitsLocked() Exits {
	via := m.viaLocked()
	out := Exits{Items: []ExitEnd{}, Use: via, State: ExitOff, KillSwitch: !m.set.NoKillSwitch, Guard: m.gErr}
	up := false
	for _, a := range m.ends {
		end := ExitEnd{Name: a.end.Name, ID: a.end.ID, InUse: via != "" && a == m.cur}
		if end.InUse {
			end.IPv4, end.IPv6 = a.routedLocked(false), a.routedLocked(true)
			up = end.IPv4 || end.IPv6
		} else if a.end.OnReady != nil {
			end.IPv4, end.IPv6 = a.end.OnReady(IPv4), a.end.OnReady(IPv6)
		}
		out.Items = append(out.Items, end)
	}
	if via == "" {
		return out
	}
	out.From = "config"
	if m.choice.Use != "" {
		out.From = "choice"
	}
	out.State = ExitLost
	switch {
	case m.guard == nil:
		out.State = ExitUnguarded
	case m.gBlock != !m.set.NoKillSwitch:
		out.State, out.KillSwitch = ExitUnguarded, m.gBlock
	case m.gErr != "":
		out.State = ExitUnguarded
	case up:
		out.State = ExitUp
	}
	return out
}

// RuleStatus is diagnostic information about effective geodata rules.
type RuleStatus struct {
	Skipped                   []string
	GeoIPRoutes, GeoIPDropped int
	NeedsGeoIP, NeedsGeoSite  bool
}

// RuleStatus reports what the current policy compiled.
func (m *Engine) RuleStatus() RuleStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	rs := m.rules
	return RuleStatus{Skipped: slices.Clone(rs.Skipped), GeoIPRoutes: rs.GeoIPRoutes, GeoIPDropped: rs.GeoIPDropped, NeedsGeoIP: rs.geoIP, NeedsGeoSite: rs.geoSite}
}

// SetTransportPeers changes the physical-path exceptions and publishes a
// new generation. The installer must reconcile peers before acknowledging
// that generation and bind the transport sockets to their physical uplink.
func (m *Engine) SetTransportPeers(peers []netip.AddrPort) error {
	peers = slices.Clone(peers)
	for i, p := range peers {
		a := p.Addr().Unmap()
		if !a.IsValid() || a.IsUnspecified() || a.Zone() != "" || p.Port() == 0 {
			return &FieldError{Field: "transport peers", Err: errors.New("invalid transport endpoint")}
		}
		peers[i] = netip.AddrPortFrom(a, p.Port())
	}
	slices.SortFunc(peers, netip.AddrPort.Compare)
	m.mu.Lock()
	defer m.mu.Unlock()
	peers = slices.Compact(peers)
	if !slices.Equal(peers, m.peers) {
		m.peers = peers
		m.peerIPs = make(map[netip.Addr]struct{}, len(peers))
		for _, peer := range peers {
			ip := peer.Addr()
			m.peerIPs[ip] = struct{}{}
			delete(m.hosts, ip)
		}
		m.hook.Store(len(peers) > 0 || m.viaLocked() != "" || m.set.DNS != DNSOff || len(m.rules.Reject) > 0)
		m.changedLocked()
	}
	return nil
}

// ReportLoop withdraws interception synchronously and retains the guard.
// Reattaching after the transport is repaired starts a new generation.
func (a *Attachment) ReportLoop() error {
	if a.looped.Swap(true) {
		return ErrLoop
	}
	a.unregister()
	a.sc.Close(ErrLoop)
	if a.end.OnLoop != nil {
		a.end.OnLoop(ErrLoop)
	}
	return ErrLoop
}

func family(ipv6 bool) Family {
	if ipv6 {
		return IPv6
	}
	return IPv4
}

func (a *Attachment) receipt(f Family) bool {
	if a.end.OnReadback == nil {
		return false
	}
	r := a.end.OnReadback(f)
	return r.Err == nil && r.Generation == a.m.gen
}
