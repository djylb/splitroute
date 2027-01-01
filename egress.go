package splitroute

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"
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

// Egress selection modes.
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
		return &FieldError{Field: "Choice.Mode", Err: errChoiceMode}
	}
	return &FieldError{Field: "Choice.Port", Err: errChoicePort}
}

// ExitState describes the effective state of the selected egress.
type ExitState string

// Effective egress states.
const (
	ExitOff       ExitState = "off"
	ExitUp        ExitState = "up"
	ExitLost      ExitState = "lost"
	ExitUnguarded ExitState = "unguarded"
)

// ExitSource identifies where the egress selection came from.
type ExitSource string

// Sources of egress selection.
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
	now := m.clock.Now()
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
		if !slices.ContainsFunc(m.ends, func(a *Attachment) bool { return a.end.Name == c.Port && a.sc.Context().Err() == nil }) {
			m.mu.Unlock()
			return Exits{}, fmt.Errorf("%w: %q", ErrNoPort, c.Port)
		}
	}
	if opts.ValidateOnly {
		out := m.exitsLocked(now)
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
	now := m.clock.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.exitsLocked(now)
}

func (m *Engine) exitsLocked(now time.Time) Exits {
	via := m.viaLocked()
	out := Exits{Items: []ExitEnd{}, Use: via, State: ExitOff, KillSwitch: !m.set.NoKillSwitch, Guard: m.gErr}
	up := false
	for _, a := range m.ends {
		end := ExitEnd{Name: a.end.Name, ID: a.end.ID, InUse: a == m.exitLocked()}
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
	m.setExitStateLocked(&out, up)
	return out
}

func (m *Engine) setExitStateLocked(out *Exits, up bool) {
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
}

// RuleStatus is diagnostic information about effective geodata rules.
type RuleStatus struct {
	Skipped                   []string
	GeoIPRoutes, GeoIPDropped int
	NeedsGeoIP, NeedsGeoSite  bool
	NeedsASN                  bool // IP-ASN rules are present
}

// RuleStatus reports compiled rules and live shared-address conflicts.
func (m *Engine) RuleStatus() RuleStatus {
	now := m.clock.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	var status RuleStatus
	if m.rules.builtin != nil {
		status = m.rules.builtin.Status()
	}
	if m.sharedConflictLocked(now) {
		status.Skipped = append(status.Skipped, SharedAddressConflict)
	}
	if m.hostLimited && m.hostCount >= m.maxHosts {
		status.Skipped = append(status.Skipped, HostNameLimit)
	}
	return status
}

// SetTransportPeers changes the physical-path exceptions and publishes a
// new generation. The installer must reconcile peers before acknowledging
// that generation and bind the transport sockets to their physical uplink.
func (m *Engine) SetTransportPeers(peers []netip.AddrPort) error {
	peers, err := normalizePeers(peers)
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return ErrClosed
	}
	peers = slices.Compact(peers)
	if !slices.Equal(peers, m.peers) {
		m.peers = peers
		// Peer exceptions apply to every port, including ports whose own
		// route plan does not change. Recheck packets already queued there.
		for _, a := range m.ends {
			a.fwdState.Store(nil)
		}
		m.peerIPs = make(map[netip.Addr]struct{}, len(peers))
		for _, peer := range peers {
			ip := peer.Addr()
			m.peerIPs[ip] = struct{}{}
			m.deleteHostLocked(ip)
		}
		m.hook.Store(m.needsPacketHookLocked(m.viaLocked()))
		m.changeBaseLocked()
	}
	return nil
}

func normalizePeers(peers []netip.AddrPort) ([]netip.AddrPort, error) {
	peers = slices.Clone(peers)
	for i, p := range peers {
		a := p.Addr().Unmap()
		if !a.IsValid() || a.IsUnspecified() || a.Zone() != "" || p.Port() == 0 {
			return nil, &FieldError{Field: fmt.Sprintf("TransportPeers[%d]", i), Err: errTransportEndpoint}
		}
		peers[i] = netip.AddrPortFrom(a, p.Port())
	}
	slices.SortFunc(peers, netip.AddrPort.Compare)
	return peers, nil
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

// exitLocked reports the configured port only while it is attached.
func (m *Engine) exitLocked() *Attachment {
	if via := m.viaLocked(); via != "" && m.cur != nil && m.cur.end.Name == via && m.cur.liveLocked() {
		return m.cur
	}
	return nil
}
