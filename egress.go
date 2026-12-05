package splitroute

import (
	"context"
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
	Port string
	Mode ChoiceMode
}

// ChoiceMode selects how a Choice uses the configured egress.
type ChoiceMode uint8

const (
	ChoicePolicy ChoiceMode = iota
	ChoiceOff
	ChoiceUse
)

func (c Choice) validate() error {
	switch c.Mode {
	case ChoicePolicy, ChoiceOff:
		if c.Port == "" {
			return nil
		}
	case ChoiceUse:
		if c.Port != "" {
			return nil
		}
	default:
		return &FieldError{Field: "Choice.Mode", Err: errors.New("unknown selection mode")}
	}
	return &FieldError{Field: "Choice.Port", Err: errors.New("a port is required only in ChoiceUse mode")}
}

// ExitState describes the effective state of the selected egress.
type ExitState string

const (
	ExitOff       ExitState = "off"
	ExitUp        ExitState = "up"
	ExitLost      ExitState = "lost"
	ExitUnguarded ExitState = "unguarded"
)

// ExitSource identifies where the egress selection came from.
type ExitSource string

const (
	ExitPolicy ExitSource = "config"
	ExitChoice ExitSource = "choice"
)

// ExitEnd describes one attached port.
type ExitEnd struct {
	Name              string
	ID                int64
	IPv4, IPv6, InUse bool
}

// Exits reports the selected egress and its effective protection.
type Exits struct {
	Guard      error
	Use        string
	From       ExitSource
	State      ExitState
	Items      []ExitEnd
	KillSwitch bool
}

// EgressOptions configure an egress selection.
type EgressOptions struct {
	Choice       Choice
	ValidateOnly bool
}

// SetEgress changes the selected egress and reconciles its guard.
func (m *Engine) SetEgress(opts EgressOptions) (Exits, error) {
	c := opts.Choice
	if err := c.validate(); err != nil {
		return Exits{}, err
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return Exits{}, ErrClosed
	}
	if c.Mode == ChoiceUse {
		if m.guardF == nil {
			m.mu.Unlock()
			return Exits{}, ErrNoGuard
		}
		if !slices.ContainsFunc(m.ends, func(a *Attachment) bool { return a.end.Name == c.Port && a.ctx.Err() == nil }) {
			m.mu.Unlock()
			return Exits{}, fmt.Errorf("%w: %q", ErrNoPort, c.Port)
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
	now := m.clock.Now()
	for _, a := range m.ends {
		end := ExitEnd{Name: a.end.Name, ID: a.end.ID, InUse: via != "" && a == m.cur}
		if end.InUse {
			end.IPv4, end.IPv6 = a.routedLocked(IPv4, now), a.routedLocked(IPv6, now)
			up = end.IPv4 || end.IPv6
		} else {
			end.IPv4, end.IPv6 = a.readyLocked(IPv4, now), a.readyLocked(IPv6, now)
		}
		out.Items = append(out.Items, end)
	}
	if via == "" {
		return out
	}
	out.From = ExitPolicy
	if m.choice.Mode == ChoiceUse {
		out.From = ExitChoice
	}
	out.State = ExitLost
	switch {
	case m.guard == nil:
		out.State = ExitUnguarded
	case m.gBlock != !m.set.NoKillSwitch:
		out.State, out.KillSwitch = ExitUnguarded, m.gBlock
	case m.gErr != nil:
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
	NeedsASN                  bool // IP-ASN rules are present
}

// RuleStatus reports what the current policy compiled.
func (m *Engine) RuleStatus() RuleStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.rules.Status()
}

// SetTransportPeers changes the physical-path exceptions and publishes a
// new generation. The installer must reconcile peers before acknowledging
// that generation and bind the transport sockets to their physical uplink.
func (m *Engine) SetTransportPeers(peers []netip.AddrPort) error {
	peers = slices.Clone(peers)
	for i, p := range peers {
		a := p.Addr().Unmap()
		if !a.IsValid() || a.IsUnspecified() || a.Zone() != "" || p.Port() == 0 {
			return &FieldError{Field: fmt.Sprintf("TransportPeers[%d]", i), Err: errors.New("invalid transport endpoint")}
		}
		peers[i] = netip.AddrPortFrom(a, p.Port())
	}
	slices.SortFunc(peers, netip.AddrPort.Compare)
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return ErrClosed
	}
	peers = slices.Compact(peers)
	if !slices.Equal(peers, m.peers) {
		m.peers = peers
		m.peerIPs = make(map[netip.Addr]struct{}, len(peers))
		for _, peer := range peers {
			ip := peer.Addr()
			m.peerIPs[ip] = struct{}{}
			delete(m.hosts, ip)
		}
		m.hook.Store(len(peers) > 0 || m.viaLocked() != "" || m.set.DNS != DNSOff || len(m.rules.reject) > 0)
		m.changeBaseLocked()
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
	if a.sc.Go("splitroute.loop", func(context.Context) error {
		a.sc.Close(ErrLoop)
		if a.end.OnLoop != nil {
			a.end.OnLoop(ErrLoop)
		}
		return nil
	}) != nil {
		a.sc.Close(ErrLoop)
	}
	return ErrLoop
}

func family(ipv6 bool) Family {
	if ipv6 {
		return IPv6
	}
	return IPv4
}
