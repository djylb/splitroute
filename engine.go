package splitroute

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/djylb/dnsx"
	"github.com/djylb/geomatch"
	"github.com/djylb/lifecycle"
	"github.com/djylb/timeshim"
	"github.com/djylb/tunx/pkt"
)

// Timing of the module.
var errStale = errors.New("splitroute: stale or excluded resolution")

const (
	// resolveTimeout bounds one resolution (local or exit side).
	resolveTimeout = 5 * time.Second
	// realTTL is the ttl of answers from the host's own resolution: the
	// system resolver reports none.
	realTTL = 60 * time.Second
	// minTTL and maxTTL bound the ttl of answers carrying an upstream
	// ttl (A35): short enough to follow changes, long enough to spare
	// the resolver.
	minTTL = 5 * time.Second
	maxTTL = 300 * time.Second
	// hostLife is how long a real-mode host route of a tunnel name stays
	// after its last answer.
	hostLife = 10 * time.Minute
	// connIdle is how long an idle fake-ip flow keeps its reverse entry
	// for replies.
	connIdle = 10 * time.Minute
	// sweepEvery is how often expired host routes and flows are dropped.
	sweepEvery = time.Minute
	// routeWait bounds how long a real-mode answer waits for its host
	// routes to be installed.
	routeWait = time.Second
)

// Safety bounds (not tunables): concurrent DNS answers in flight, and the
// real-mode host routes held (one kernel route each).
const (
	maxInflight = 256
	maxHosts    = 65536
)

// Config configures the interception engine.
type Config struct {
	Clock           timeshim.Clock
	Log             *slog.Logger
	Geo             *geomatch.GeoData
	OnLocal         ResolveFunc
	OnQuery         dnsx.Handler
	OnGuard         func(GuardOptions) (Guard, error)
	OnClaim         func() (func(), error)
	Policy          Settings
	MaxInflight     int
	MaxHostRoutes   int
	PrivatePrefixes []netip.Prefix
	// OnListenTCP opens an unmarked dual-stack wildcard TCP listener on a free port.
	OnListenTCP func(context.Context) (net.Listener, error)
}

// StartOptions restore state before host routing is enabled.
type StartOptions struct {
	Cursor CursorStore
	Choice Choice
}

// Retry bounds of the exit guard after a failure to install or change it.
const (
	guardRetryInitial = time.Second
	guardRetryMax     = time.Minute
)

// Engine owns route and DNS state for attached devices.
type Engine struct {
	clock           timeshim.Clock
	local           ResolveFunc
	maxHosts        int
	cursor          CursorStore
	privatePrefixes []netip.Prefix
	epoch           uint64
	peers           []netip.AddrPort
	peerIPs         map[netip.Addr]struct{}
	startMu         sync.Mutex
	cursorMu        sync.Mutex
	log             *slog.Logger
	sem             chan struct{}
	geo             *geomatch.GeoData
	names           dnsx.Handler // nil: none

	setMu sync.Mutex // one Set at a time: the last compiled wins

	fake atomic.Bool // fake-ip on: inbound packets are looked at
	hook atomic.Bool // dns or reject ranges on: outbound packets are looked at

	mu      sync.Mutex
	set     Settings
	rules   *Rules
	pool    *fakePool                // fake-ip; nil otherwise
	hosts   map[netip.Addr]time.Time // real mode: host routes of tunnel names, until
	conns   map[connKey]*connVal     // fake-ip: flows to translated addresses
	forward map[connKey]*connVal     // original flow → its pinned translation
	cur     *Attachment              // the access end intercepted; nil: none
	ends    []*Attachment            // the live access ends, in start order
	// choice is the operator's exit choice (exit.use, exit.off); it
	// overrides intercept.exit.
	choice   Choice
	guard    Guard  // the open exit guard; nil: none
	gErr     string // the last guard failure; "" none
	guardF   func(GuardOptions) (Guard, error)
	claimF   func() (func(), error)
	claimed  func() // releases the claim; nil: none held
	sc       *lifecycle.Scope
	gMu      sync.Mutex
	gRetry   *timeshim.ChanTimer
	gDelay   time.Duration
	done     chan struct{}
	closeErr error

	gen    uint64        // plan generation
	chg    chan struct{} // closed and replaced on each plan change
	gBlock bool          // the open guard has the kill switch
	// started: Start ran and the claim is held; host effects (the guard,
	// the intercept routing of the access ends) exist only from then.
	started   bool
	closed    bool
	listenTCP func(context.Context) (net.Listener, error)
	tcpServer *dnsx.Server
	tcp       tcpState
}

type connKey struct {
	proto         uint8
	local, remote netip.AddrPort // remote: the exit side's address
}

type connVal struct {
	fake, real netip.Addr
	used       time.Time
}

// New validates the configuration and constructs the engine.
func New(c Config) (*Engine, error) {
	if c.MaxInflight < 0 || c.MaxHostRoutes < 0 {
		return nil, &FieldError{Field: "limits", Err: errors.New("must be nonnegative")}
	}
	if c.MaxInflight == 0 {
		c.MaxInflight = maxInflight
	}
	if c.MaxHostRoutes == 0 {
		c.MaxHostRoutes = maxHosts
	}
	if c.Clock == nil {
		c.Clock = timeshim.Real
	}
	if c.Log == nil {
		c.Log = slog.New(slog.DiscardHandler)
	}
	m := &Engine{listenTCP: c.OnListenTCP, clock: c.Clock, local: c.OnLocal, privatePrefixes: slices.Clone(c.PrivatePrefixes), log: c.Log, geo: c.Geo, sem: make(chan struct{}, c.MaxInflight), maxHosts: c.MaxHostRoutes, chg: make(chan struct{}), done: make(chan struct{}), guardF: c.OnGuard, claimF: c.OnClaim, names: c.OnQuery}
	if err := m.SetPolicy(c.Policy); err != nil {
		return nil, err
	}
	return m, nil
}

// Start takes the host claim (sweeping what an earlier run left) and
// from then on keeps the exit guard as the settings and the exit choice
// want; its retries run in sc. It runs after the instance lock is held
// . A failed claim leaves the module without host effects: the
// access ends route only their own targets and an exit in use reports
// unguarded.
func (m *Engine) Start(sc *lifecycle.Scope, opts StartOptions) error {
	if sc == nil {
		return &FieldError{Field: "scope", Err: errors.New("required")}
	}
	m.startMu.Lock()
	defer m.startMu.Unlock()
	m.mu.Lock()
	if m.started || m.closed {
		m.mu.Unlock()
		return fmt.Errorf("splitroute: engine already started or closed")
	}
	m.cursor, m.choice = opts.Cursor, opts.Choice
	m.mu.Unlock()
	m.resumeFake()
	if m.listenTCP != nil {
		if err := m.startTCP(sc); err != nil {
			return err
		}
	}
	var release func()
	var err error
	if m.claimF != nil {
		release, err = m.claimF()
	}
	m.mu.Lock()
	if err != nil {
		m.gErr = err.Error()
		m.mu.Unlock()
		return errors.Join(fmt.Errorf("splitroute: claim routes: %w", err), m.stopTCP())
	}
	if m.closed {
		m.mu.Unlock()
		if release != nil {
			release()
		}
		return fmt.Errorf("splitroute: engine closed during claim")
	}
	m.sc, m.started, m.claimed = sc, true, release
	m.reselectLocked()
	m.mu.Unlock()
	if err := sc.Go("splitroute.close", func(ctx context.Context) error {
		select {
		case <-ctx.Done():
			return m.Close()
		case <-m.done:
			return nil
		}
	}); err != nil {
		return errors.Join(err, m.Close())
	}
	m.syncGuard()
	return nil
}

func (m *Engine) resumeFake() {
	m.cursorMu.Lock()
	defer m.cursorMu.Unlock()
	m.mu.Lock()
	store, p := m.cursor, m.pool
	m.mu.Unlock()
	if store == nil || p == nil {
		return
	}
	mark, err := store.LoadCursor(p.pool)
	if err != nil {
		m.log.Warn("splitroute: read fake-IP cursor", "err", err)
	}
	m.mu.Lock()
	want := p.resume(mark)
	m.mu.Unlock()
	m.persistFake(store, p, want)
}

func (m *Engine) saveFake(p *fakePool, mark netip.Addr) {
	m.cursorMu.Lock()
	defer m.cursorMu.Unlock()
	m.mu.Lock()
	store := m.cursor
	current := m.pool == p && p.want == mark
	m.mu.Unlock()
	if current && store != nil {
		m.persistFake(store, p, mark)
	}
}

func (m *Engine) persistFake(store CursorStore, p *fakePool, mark netip.Addr) {
	if !mark.IsValid() {
		return
	}
	err := store.SaveCursor(p.pool, mark)
	m.mu.Lock()
	if m.pool == p {
		if err == nil {
			p.saved(mark)
		} else if p.want == mark {
			p.want = netip.Addr{}
		}
	}
	m.mu.Unlock()
	if err != nil {
		m.log.Warn("splitroute: save fake-IP cursor", "err", err)
	}
}

// Close detaches devices, removes the guard and releases the host claim.
func (m *Engine) Close() error {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		<-m.done
		return m.closeErr
	}
	m.closed, m.started = true, false
	ends := m.ends
	m.ends = nil
	m.reselectLocked()
	m.mu.Unlock()
	for _, a := range ends {
		a.sc.Close(nil)
	}
	for _, a := range ends {
		<-a.Done()
	}
	tcpErr := m.stopTCP()
	m.gMu.Lock()
	m.mu.Lock()
	guard, release := m.guard, m.claimed
	m.guard, m.claimed = nil, nil
	if m.gRetry != nil {
		m.gRetry.Stop()
		m.gRetry = nil
	}
	m.mu.Unlock()
	if guard != nil {
		if err := guard.Close(); err != nil {
			m.closeErr = fmt.Errorf("splitroute: close guard: %w", err)
		}
	}
	if release != nil {
		release()
	}
	m.gMu.Unlock()
	m.closeErr = errors.Join(m.closeErr, tcpErr)
	close(m.done)
	return m.closeErr
}

// Done closes after all engine resources have been released.
func (m *Engine) Done() <-chan struct{} { return m.done }

// Err returns the terminal cleanup error after Done closes.
func (m *Engine) Err() error {
	select {
	case <-m.done:
		return m.closeErr
	default:
		return nil
	}
}

// SetPolicy applies new settings (a reload): the plan follows at once; the
// fake-ip mappings stay unless the dns mode or pool changed.
func (m *Engine) SetPolicy(s Settings) error {
	if err := s.Validate(); err != nil {
		return err
	}
	m.setMu.Lock()
	defer m.setMu.Unlock()
	if err := m.applyLocked(s, nil); err != nil {
		return err
	}
	m.syncGuard()
	m.resumeFake() // a new pool continues its own saved cursor
	return nil
}

// RefreshGeo compiles the settings in effect again (the geodata changed).
func (m *Engine) RefreshGeo() error {
	m.setMu.Lock()
	defer m.setMu.Unlock()
	// A refresh may still skip rules that were already unavailable. Keep
	// the published plan if a file needed by an active rule becomes unreadable.
	m.mu.Lock()
	s := m.set
	skipped := make(map[string]bool, len(m.rules.Skipped))
	for _, rule := range m.rules.Skipped {
		skipped[rule] = true
	}
	m.mu.Unlock()
	if err := m.applyLocked(s, skipped); err != nil {
		return err
	}
	m.syncGuard()
	return nil
}

// applyLocked compiles and applies s (m.setMu held).
func (m *Engine) applyLocked(s Settings, skipped map[string]bool) error {
	rs, err := compileRules(RulesConfig{Rules: s.Rules, Geo: m.geo, GeoIPRoutesMax: s.GeoIPRoutesMax, PrivatePrefixes: m.privatePrefixes}, skipped)
	if err != nil {
		return err
	}
	for _, r := range rs.Skipped {
		m.log.Warn("splitroute: rule skipped: its geodata file is missing", "rule", r)
	}
	if rs.GeoIPDropped > 0 {
		m.log.Warn("splitroute: GEOIP ranges past intercept.geoip_routes_max are left out", "routes", rs.GeoIPRoutes, "dropped", rs.GeoIPDropped)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if s.DNS != m.set.DNS || s.Prefix() != m.set.Prefix() || m.rules == nil {
		m.pool = nil
		if s.DNS == DNSFakeIP {
			m.pool = newFakePool(s.Prefix())
		}
	}
	if m.closed {
		return fmt.Errorf("splitroute: engine closed")
	}
	s.Include, s.Exclude, s.Rules = slices.Clone(s.Include), slices.Clone(s.Exclude), slices.Clone(s.Rules)
	m.set, m.rules = s, rs
	m.invalidateLocked()
	m.reselectLocked()
	return nil
}

// reselectLocked picks the intercepted end and publishes the plan (m.mu
// held): with an exit in use, the end named so (nil while it is not up:
// the exit is lost); else the first end. The guard follows in syncGuard,
// which every caller runs after releasing m.mu. Before Start nothing is
// selected: the ends have no plan (no routing exists before the claim).
func (m *Engine) invalidateLocked() {
	m.epoch++
	m.hosts = make(map[netip.Addr]time.Time)
	m.conns = make(map[connKey]*connVal)
	m.forward = make(map[connKey]*connVal)
	if m.pool != nil {
		for _, e := range m.pool.byName {
			e.real = netip.Addr{}
			e.expires = time.Time{}
			e.flows = 0
		}
	}
}

func (m *Engine) reselectLocked() {
	via := m.viaLocked()
	prev := m.cur
	m.cur = nil
	for _, a := range m.ends {
		if m.started && (via == "" || a.end.Name == via) && a.ctx.Err() == nil {
			m.cur = a
			break
		}
	}
	if m.cur != prev {
		m.invalidateLocked()
	}

	m.fake.Store(m.pool != nil)
	m.hook.Store(len(m.peers) > 0 || via != "" || m.set.DNS != DNSOff || len(m.rules.Reject) > 0)
	if via == "" {
		m.gErr = ""
	}
	m.changedLocked()
}

// viaLocked is the exit in use: the operator's choice, else
// intercept.exit; "" none.
func (m *Engine) viaLocked() string {
	switch {
	case m.choice.Off:
		return ""
	case m.choice.Use != "":
		return m.choice.Use
	}
	return m.set.Exit
}

// syncGuard brings the exit guard to what the settings want (an exit in
// use; the kill switch unless turned off): opened, changed in place
// (SetBlock: the DNS capture stays, no window of the old state removed
// before the new one is up, M50) or closed. Its system calls run outside
// m.mu, one at a time. A failure keeps the guard as it was, is reported
// (exit state unguarded while none is open, guard_error) and retried with
// backoff.
func (m *Engine) syncGuard() {
	m.gMu.Lock()
	defer m.gMu.Unlock()
	m.mu.Lock()
	if !m.started || m.guardF == nil {
		m.mu.Unlock()
		return
	}
	on, block, g, gBlock := m.viaLocked() != "", !m.set.NoKillSwitch, m.guard, m.gBlock
	m.mu.Unlock()
	var err error
	switch {
	case !on && g != nil:
		err = g.Close()
		if err == nil {
			g = nil
		}
	case on && g == nil:
		g, err = m.guardF(GuardOptions{Block: block})
		if g == nil && err == nil {
			err = ErrNoGuard
		}
		gBlock = block
	case on && gBlock != block:
		if err = g.SetBlock(GuardOptions{Block: block}); err == nil {
			gBlock = block
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.guard, m.gBlock = g, gBlock
	if err == nil {
		m.gErr = ""
		m.gDelay = 0
		return
	}
	m.gErr = err.Error()
	m.log.Error("splitroute: exit guard not as configured: DNS capture or the kill switch may not be enforced; retrying", "err", err, "guard_open", g != nil, "kill_switch", gBlock)
	if m.gRetry == nil && m.sc != nil {
		m.gDelay = min(max(m.gDelay*2, guardRetryInitial), guardRetryMax)
		t := timeshim.NewTimer(m.clock, m.gDelay)
		m.gRetry = t
		if m.sc.Go("intercept.guard.retry", func(ctx context.Context) error {
			select {
			case <-ctx.Done():
				t.Stop()
				return nil
			case <-m.done:
				t.Stop()
				return nil
			case <-t.C:
			}
			m.mu.Lock()
			if m.gRetry == t {
				m.gRetry = nil
			}
			m.mu.Unlock()
			m.syncGuard()
			return nil
		}) != nil {
			t.Stop()
			m.gRetry = nil
		}
	}
}

// changedLocked publishes a plan change (m.mu held).
func (m *Engine) changedLocked() {
	m.gen++
	close(m.chg)
	m.chg = make(chan struct{})
}

// plan is the routing plan of the current settings for end a: none for
// an end that is not the intercepted one.
func (m *Engine) plan(a *Attachment) Plan {
	m.mu.Lock()
	defer m.mu.Unlock()
	if a != m.cur || a.ctx.Err() != nil || a.looped.Load() {
		return Plan{}
	}
	s, rs := m.set, m.rules
	// Using an exit is global.
	p := Plan{Version: m.gen, TransportPeers: slices.Clone(m.peers), Global: s.Global || m.viaLocked() != "", LANTunnel: s.LANTunnel}
	p.Include = slices.Concat(s.Include, rs.Tunnel, rs.Reject)
	p.Exclude = slices.Concat(s.Exclude, rs.Direct)
	for _, peer := range m.peers {
		ip := peer.Addr()
		p.Exclude = append(p.Exclude, netip.PrefixFrom(ip, ip.BitLen()))
	}
	if s.DNS != DNSOff {
		p.DNS = []netip.Addr{s.DNSAddr()}
	}
	switch s.DNS {
	case DNSFakeIP:
		p.Extra = append(p.Extra, s.Prefix())
	case DNSReal:
		d := s.DNSAddr()
		p.Extra = append(p.Extra, netip.PrefixFrom(d, d.BitLen()))
		for _, a := range slices.SortedFunc(maps.Keys(m.hosts), netip.Addr.Compare) {
			p.Extra = append(p.Extra, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	if m.tcp.port != 0 && (s.DNS != DNSOff || m.viaLocked() != "") {
		for _, a := range []netip.Addr{m.tcpSource(IPv4), m.tcpSource(IPv6)} {
			prefix := netip.PrefixFrom(a, a.BitLen())
			if !slices.Contains(p.Extra, prefix) {
				p.Extra = append(p.Extra, prefix)
			}
		}
	}
	return p
}

// Attach connects an access device to the engine.
// Every end gets one; only the selected end (the exit in use, else the
// first end) has a plan and hooks, the others route only their own
// targets. Its goroutines (DNS answers, the sweeper) run in a child of sc.
func (m *Engine) Attach(sc *lifecycle.Scope, end Port) (*Attachment, error) {
	if sc == nil {
		return nil, &FieldError{Field: "scope", Err: errors.New("required")}
	}
	child, err := sc.Child("splitroute", lifecycle.Isolate(func(err error) { m.log.Warn("intercept", "err", err) }))
	if err != nil {
		return nil, fmt.Errorf("splitroute: attach: %w", err)
	}
	a := &Attachment{m: m, end: end, sc: child, ctx: child.Context()}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		child.Close(nil)
		return nil, fmt.Errorf("splitroute: engine closed")
	}
	m.ends = append(m.ends, a)
	m.reselectLocked()
	m.mu.Unlock()
	if err := child.Go("splitroute.sweep", func(context.Context) error {
		defer a.unregister()
		a.sweep()
		return nil
	}); err != nil {
		a.Close()
		return nil, fmt.Errorf("splitroute: attach: %w", err)
	}
	m.syncGuard()
	return a, nil
}

func (a *Attachment) unregister() {
	m := a.m
	m.mu.Lock()
	if slices.Contains(m.ends, a) {
		m.ends = slices.DeleteFunc(m.ends, func(x *Attachment) bool { return x == a })
		m.reselectLocked()
	}
	m.mu.Unlock()
}

// Close removes the attachment and waits for its work to finish.
func (a *Attachment) Close() {
	a.unregister()
	a.sc.Close(nil)
	<-a.Done()
}

// Done closes when attachment tasks have finished.
func (a *Attachment) Done() <-chan struct{} { return a.sc.Finished() }

// Err returns the attachment's terminal error.
func (a *Attachment) Err() error {
	if err := a.sc.Err(); err != nil {
		return fmt.Errorf("splitroute: %w", err)
	}
	return nil
}

// Attachment handles packets and route updates for one access device.
type Attachment struct {
	m   *Engine
	end Port
	sc  *lifecycle.Scope
	ctx context.Context // sc's: ends with release

	attempted atomic.Uint64 // latest generation processed by the device watcher
	ack       sync.Mutex
	acked     chan struct{} // closed when applied advances
	looped    atomic.Bool
}

func (a *Attachment) Plan() Plan { return a.m.plan(a) }

// Watch calls changed now and after each plan change until ctx ends.
func (a *Attachment) Watch(ctx context.Context, onChange func()) {
	for {
		a.m.mu.Lock()
		ch, gen := a.m.chg, a.m.gen
		a.m.mu.Unlock()
		onChange() // reads the plan of gen or later
		a.advance(gen)
		select {
		case <-ctx.Done():
			return
		case <-a.ctx.Done():
			if ctx.Err() == nil {
				onChange()
			}
			return
		case <-ch:
		}
	}
}

// advance wakes queries after the installation attempt for gen. The device owns the readback result.
func (a *Attachment) advance(gen uint64) {
	for prev := a.attempted.Load(); prev < gen; prev = a.attempted.Load() {
		if a.attempted.CompareAndSwap(prev, gen) {
			break
		}
	}
	a.ack.Lock()
	if a.acked != nil {
		close(a.acked)
		a.acked = nil
	}
	a.ack.Unlock()
}

// waitAttempt waits for the device to process gen or for the query deadline.
func (a *Attachment) waitAttempt(gen uint64) {
	t := timeshim.NewTimer(a.m.clock, routeWait)
	defer t.Stop()
	for a.attempted.Load() < gen {
		a.ack.Lock()
		if a.acked == nil {
			a.acked = make(chan struct{})
		}
		ch := a.acked
		a.ack.Unlock()
		if a.attempted.Load() >= gen {
			return
		}
		select {
		case <-ch:
		case <-t.C:
			return
		case <-a.ctx.Done():
			return
		}
	}
}

// Outbound answers DNS queries to the DNS address, translates fake
// addresses to the exit side's and drops reject ranges and unknown fake
// addresses.
func (a *Attachment) Outbound(b []byte) Verdict {
	if !a.m.hook.Load() && !a.looped.Load() {
		return Pass
	}
	f, ok := pkt.FlowOf(b)
	if !ok {
		return Pass
	}
	m, dst := a.m, f.Dst.Addr()
	now := m.clock.Now()
	m.mu.Lock()
	if a.looped.Load() {
		m.mu.Unlock()
		return Drop
	}
	if a != m.cur || a.ctx.Err() != nil {
		block := m.viaLocked() != "" && a.end.Name == m.viaLocked()
		m.mu.Unlock()
		if block {
			return Drop
		}
		return Pass
	}
	if a.isPeerLocked(dst) {
		m.mu.Unlock()
		_ = a.ReportLoop()
		return Drop
	}
	if f.Proto == pkt.ProtoTCP {
		if m.tcp.port != 0 && f.Src.Port() == m.tcp.port && dst == m.tcpSource(family(dst.Is6())) {
			echo := a.tcpReplyLocked(b, f)
			m.mu.Unlock()
			if echo && a.end.OnInject != nil {
				a.end.OnInject(b)
			}
			return Drop
		}
		if f.Dst.Port() == 53 && (m.viaLocked() != "" || m.set.DNS != DNSOff && dst == m.set.DNSAddr()) {
			redirect := a.tcpRedirectLocked(b, f, now)
			m.mu.Unlock()
			if redirect && a.end.OnInject != nil {
				a.end.OnInject(b)
			}
			return Drop
		}
	}
	if m.viaLocked() != "" {
		// Using an exit: every DNS question (port 53, captured by the
		// guard's policy routing) is answered here; IPv6 the exit does
		// not carry is answered unreachable.
		if f.Proto == 17 && f.Dst.Port() == 53 {
			epoch := m.epoch
			m.mu.Unlock()
			a.answerAsync(b, epoch)
			return Drop
		}
		if !a.routedLocked(dst.Is6()) {
			m.mu.Unlock()
			if u := pkt.Unreachable(b); u != nil {
				if a.end.OnInject != nil {
					a.end.OnInject(u)
				}
			}
			return Drop
		}
	}
	if m.set.DNS != DNSOff && dst == m.set.DNSAddr() {
		epoch := m.epoch
		m.mu.Unlock()
		if f.Proto == 17 && f.Dst.Port() == 53 {
			a.answerAsync(b, epoch)
		}
		return Drop
	}
	if m.pool != nil && m.pool.pool.Contains(dst) {
		if !a.routedLocked(false) {
			m.mu.Unlock()
			return Drop
		}
		e := m.pool.get(dst, now)
		if e == nil || !e.real.IsValid() || a.isPeerLocked(e.real) {
			m.mu.Unlock()
			return Drop // not a current mapping: never leaves as a fake address
		}
		original := connKey{proto: f.Proto, local: f.Src, remote: f.Dst}
		v := m.forward[original]
		if v == nil {
			k := connKey{proto: f.Proto, local: f.Src, remote: netip.AddrPortFrom(e.real, f.Dst.Port())}
			if m.conns[k] != nil {
				m.mu.Unlock()
				return Drop
			}
			v = &connVal{fake: dst, real: e.real, used: now}
			m.conns[k], m.forward[original] = v, v
			e.flows++
		}
		if a.isPeerLocked(v.real) {
			m.mu.Unlock()
			return Drop
		}
		v.used = now
		pkt.RewriteAddr(b, true, v.real)
		m.mu.Unlock()
		return Pass
	}
	if action, _ := m.rules.IP(dst); action == Reject {
		m.mu.Unlock()
		return Drop
	}
	m.mu.Unlock()
	return Pass
}

// Inbound translates replies from exit addresses back to the fake
// address their flow used.
func (a *Attachment) Inbound(b []byte) {
	m := a.m
	if !m.fake.Load() {
		return
	}
	f, ok := pkt.FlowOf(b)
	if !ok {
		return
	}
	m.mu.Lock()
	if a != m.cur || a.ctx.Err() != nil || a.isPeerLocked(f.Src.Addr()) {
		m.mu.Unlock()
		return
	}
	var fake netip.Addr
	if v := m.conns[connKey{proto: f.Proto, local: f.Dst, remote: f.Src}]; v != nil {
		fake = v.fake
		v.used = m.clock.Now()
	}
	if fake.IsValid() {
		pkt.RewriteAddr(b, false, fake)
	}
	m.mu.Unlock()
}

// sweep drops expired host routes and idle flows until the end stops.
func (a *Attachment) sweep() {
	m := a.m
	for {
		if err := timeshim.Sleep(a.ctx, m.clock, sweepEvery); err != nil {
			return
		}
		now := m.clock.Now()
		m.mu.Lock()
		m.tcp.expire(now)
		n := len(m.hosts)
		maps.DeleteFunc(m.hosts, func(_ netip.Addr, until time.Time) bool { return !now.Before(until) })
		if len(m.hosts) != n {
			m.changedLocked()
		}
		for k, v := range m.conns {
			if now.Sub(v.used) >= connIdle {
				delete(m.conns, k)
				delete(m.forward, connKey{proto: k.proto, local: k.local, remote: netip.AddrPortFrom(v.fake, k.remote.Port())})
				if e := m.pool.byAddr[v.fake]; e != nil {
					e.flows--
				}
			}
		}
		m.mu.Unlock()
	}
}

// answerAsync answers the DNS question in b on its own goroutine (the
// resolution may take a round trip); beyond maxInflight it is dropped
// (the client retries).
func (a *Attachment) answerAsync(b []byte, epoch uint64) {
	if a.end.OnInject == nil {
		return
	}
	src, dst, payload, ok := pkt.UDPPayload(b)
	if !ok {
		return
	}
	select {
	case a.m.sem <- struct{}{}:
	default:
		return
	}
	q := slices.Clone(payload)
	if !a.goTracked(func() {
		defer func() { <-a.m.sem }()
		if response := a.answer(q, epoch); response.data != nil {
			a.m.mu.Lock()
			valid := a.responseValidLocked(epoch, response)
			a.m.mu.Unlock()
			if valid {
				a.end.OnInject(pkt.UDPPacket(dst, src, dnsx.LimitUDP(q, response.data)))
			}
		}
	}) {
		<-a.m.sem
	}
}

// goTracked runs f in the end's scope; false once released.
func (a *Attachment) goTracked(f func()) bool {
	return a.sc.Go("splitroute.dns", func(context.Context) error { f(); return nil }) == nil
}

type dnsResponse struct {
	data       []byte
	generation uint64
	family     Family
}

func reply(x dnsx.Query, code dnsx.RCode, addrs []netip.Addr, ttl time.Duration) dnsResponse {
	return dnsResponse{data: dnsx.Reply(x, code, addrs, ttl)}
}

func routeReply(x dnsx.Query, addrs []netip.Addr, ttl time.Duration, generation uint64) dnsResponse {
	r := reply(x, dnsx.RCodeOK, addrs, ttl)
	if len(addrs) > 0 {
		r.generation, r.family = generation, family(x.Type == dnsx.TypeAAAA)
	}
	return r
}

// answer is the response to DNS message q; nil: none.
func (a *Attachment) answer(q []byte, epoch uint64) dnsResponse {
	x, rc, ok := dnsx.ParseQuery(q)
	if !ok {
		return dnsResponse{}
	}
	if rc != 0 {
		return reply(x, rc, nil, 0)
	}
	m := a.m
	m.mu.Lock()
	if !a.currentLocked(epoch) {
		m.mu.Unlock()
		return dnsResponse{}
	}
	act, hit := m.rules.Name(x.Name)
	mode, exit := m.set.DNS, m.viaLocked() != ""
	m.mu.Unlock()
	if !exit && m.names != nil {
		if r, ok := m.names(q); ok {
			return dnsResponse{data: r} // a private name, or NXDOMAIN under its suffix
		}
	}
	if !hit {
		act = Direct
	}
	switch {
	case act == Reject:
		return reply(x, dnsx.RCodeNXDomain, nil, 0)
	case x.Type != dnsx.TypeA && x.Type != dnsx.TypeAAAA:
		return reply(x, dnsx.RCodeOK, nil, 0)
	case act == Tunnel && mode == DNSFakeIP:
		return a.answerFake(x, epoch)
	case exit:
		// Using an exit every name is resolved on the exit side: the
		// host's resolver would be asked through the captured port 53
		// again, and must not leak past the exit.
		return a.answerExit(x)
	}
	addrs, rc := a.local(x.Name)
	if rc != 0 {
		return reply(x, rc, nil, 0)
	}
	if act == Tunnel { // real mode: host routes into the device first
		addrs = slices.DeleteFunc(addrs, func(ip netip.Addr) bool {
			return !ip.IsValid() || (x.Type == dnsx.TypeA && !ip.Is4()) || (x.Type == dnsx.TypeAAAA && !ip.Is6())
		})
		routed, gen := a.routeHosts(addrs, epoch)
		return routeReply(x, routed, realTTL, gen)
	}
	return reply(x, dnsx.RCodeOK, addrs, realTTL)
}

// answerFake answers a tunnel name with its fake address once the exit
// side resolved it (an IPv4 address: the pool is IPv4; other types get
// an empty answer).
func (a *Attachment) answerFake(x dnsx.Query, epoch uint64) dnsResponse {
	version := a.routeVersion(false)
	if x.Type != dnsx.TypeA || version == 0 {
		return reply(x, dnsx.RCodeOK, nil, 0)
	}
	m := a.m
	now := m.clock.Now()
	m.mu.Lock()
	if m.pool == nil || !a.currentLocked(epoch) {
		m.mu.Unlock()
		return reply(x, dnsx.RCodeServFail, nil, 0)
	}
	p := m.pool
	e := p.lookup(x.Name, now)
	if e == nil {
		m.mu.Unlock()
		m.log.Warn("splitroute: fake-IP pool exhausted", "pool", p.pool)
		return reply(x, dnsx.RCodeServFail, nil, 0)
	}
	fake, want := e.addr, p.want
	fresh := e.real.IsValid() && !a.isPeerLocked(e.real) && now.Before(e.expires)
	if !fresh && e.resolving != nil {
		pending := e.resolving
		m.mu.Unlock()
		select {
		case <-pending:
		case <-a.ctx.Done():
			return dnsResponse{}
		}
		m.mu.Lock()
		fresh = a.currentLocked(epoch) && m.pool == p && p.byName[x.Name] == e && e.real.IsValid() && !a.isPeerLocked(e.real) && m.clock.Now().Before(e.expires)
		m.mu.Unlock()
		if !fresh {
			return reply(x, dnsx.RCodeServFail, nil, 0)
		}
	} else {
		if !fresh {
			e.resolving = make(chan struct{})
		}
		m.mu.Unlock()
		if want.IsValid() {
			a.goTracked(func() { m.saveFake(p, want) })
		}
		if !fresh {
			rc, err := a.exit(x.Name, e, epoch)
			m.mu.Lock()
			close(e.resolving)
			e.resolving = nil
			m.mu.Unlock()
			if err != nil {
				return reply(x, rc, nil, 0)
			}
		}
	}
	if a.routeVersion(false) != version {
		return reply(x, dnsx.RCodeOK, nil, 0)
	}
	return routeReply(x, []netip.Addr{fake}, FakeTTL, version)
}

// exit resolves name on the exit side and records its first IPv4
// address for fake; the dnsx.RCode of a failure.
func (a *Attachment) exit(name string, e *fakeEntry, epoch uint64) (dnsx.RCode, error) {
	ctx, cancel := timeshim.WithTimeout(a.ctx, a.m.clock, resolveTimeout)
	defer cancel()
	if a.end.OnResolve == nil {
		return dnsx.RCodeServFail, ErrRefused
	}
	addrs, ttl, err := a.end.OnResolve(ctx, name)
	if err = errors.Join(err, ctx.Err()); err != nil {
		a.m.log.Debug("splitroute: exit-side resolution failed", "name", name, "err", err)
		if errors.Is(err, ErrRefused) {
			return dnsx.RCodeRefused, err
		}
		return dnsx.RCodeServFail, err
	}
	i := slices.IndexFunc(addrs, func(x netip.Addr) bool { return x.Unmap().Is4() })
	if i < 0 {
		return dnsx.RCodeOK, errors.New("no IPv4 address") // an empty answer
	}
	m := a.m
	m.mu.Lock()
	defer m.mu.Unlock()
	if !a.currentLocked(epoch) || m.pool == nil || m.pool.byName[name] != e || a.isPeerLocked(addrs[i].Unmap()) {
		return dnsx.RCodeServFail, errStale
	}
	e.real, e.expires = addrs[i].Unmap(), m.clock.Now().Add(clampTTL(ttl))
	return 0, nil
}

// local resolves name with the host's resolver (physically bound sockets: never
// through the device); the dnsx.RCode of a failure.
func (a *Attachment) local(name string) ([]netip.Addr, dnsx.RCode) {
	ctx, cancel := timeshim.WithTimeout(a.ctx, a.m.clock, resolveTimeout)
	defer cancel()
	if a.m.local == nil {
		return nil, dnsx.RCodeServFail
	}
	addrs, _, err := a.m.local(ctx, name)
	if err = errors.Join(err, ctx.Err()); err != nil {
		var de *net.DNSError
		if errors.As(err, &de) && de.IsNotFound {
			return nil, dnsx.RCodeNXDomain
		}
		if ctx.Err() != nil && a.ctx.Err() == nil {
			a.m.log.Warn("splitroute: the host's resolver did not answer; it must not point at the intercept DNS address", "name", name)
		}
		return nil, dnsx.RCodeServFail
	}
	addrs = slices.Clone(addrs)
	for i := range addrs {
		addrs[i] = addrs[i].Unmap()
	}
	return addrs, 0
}

// routeHosts holds host routes into the device for addrs (real mode
// tunnel names) and waits until they are installed.
func (a *Attachment) routeHosts(addrs []netip.Addr, epoch uint64) ([]netip.Addr, uint64) {
	m := a.m
	until := m.clock.Now().Add(hostLife)
	m.mu.Lock()
	if !a.currentLocked(epoch) {
		m.mu.Unlock()
		return nil, 0
	}
	added := false
	for _, x := range addrs {
		if a.isPeerLocked(x) {
			continue
		}
		if _, ok := m.hosts[x]; !ok {
			if len(m.hosts) >= m.maxHosts {
				m.log.Warn("splitroute: too many real-mode host routes; name not routed", "addr", x.String())
				continue
			}
			added = true
		}
		m.hosts[x] = until
	}
	if added {
		m.changedLocked()
	}
	gen := m.gen
	m.mu.Unlock()
	a.waitAttempt(gen)
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.DeleteFunc(addrs, func(ip netip.Addr) bool {
		_, installed := m.hosts[ip]
		return !a.currentLocked(epoch) || !installed || !a.routedLocked(ip.Is6())
	}), m.gen
}

// routedLocked reports whether the selected end verified the current plan for this family.
func (a *Attachment) routedLocked(ipv6 bool) bool {
	return a == a.m.cur && a.ctx.Err() == nil && a.receipt(family(ipv6))
}

func (a *Attachment) routeVersion(ipv6 bool) uint64 {
	a.m.mu.Lock()
	defer a.m.mu.Unlock()
	if a.routedLocked(ipv6) {
		return a.m.gen
	}
	return 0
}

// answerExit answers x with the exit side's resolution (an exit in use):
// the addresses of the dnsx.Query's family; none of IPv6 when the exit
// carries no IPv6.
func (a *Attachment) answerExit(x dnsx.Query) dnsResponse {
	version := a.routeVersion(x.Type == dnsx.TypeAAAA)
	if x.Type != dnsx.TypeA && x.Type != dnsx.TypeAAAA || version == 0 {
		return reply(x, dnsx.RCodeOK, nil, 0)
	}
	ctx, cancel := timeshim.WithTimeout(a.ctx, a.m.clock, resolveTimeout)
	defer cancel()
	if a.end.OnResolve == nil {
		return reply(x, dnsx.RCodeServFail, nil, 0)
	}
	addrs, ttl, err := a.end.OnResolve(ctx, x.Name)
	if err = errors.Join(err, ctx.Err()); err != nil {
		if errors.Is(err, ErrRefused) {
			return reply(x, dnsx.RCodeRefused, nil, 0)
		}
		return reply(x, dnsx.RCodeServFail, nil, 0)
	}
	if a.routeVersion(x.Type == dnsx.TypeAAAA) != version {
		return reply(x, dnsx.RCodeOK, nil, 0)
	}
	var out []netip.Addr
	for _, ad := range addrs {
		if ad = ad.Unmap(); ad.IsValid() && ad.Is4() == (x.Type == dnsx.TypeA) {
			out = append(out, ad)
		}
	}
	return routeReply(x, out, clampTTL(ttl), version)
}

// clampTTL bounds an upstream ttl to [minTTL, maxTTL].
func clampTTL(d time.Duration) time.Duration { return min(max(d, minTTL), maxTTL) }

func (a *Attachment) responseValidLocked(epoch uint64, response dnsResponse) bool {
	return a.currentLocked(epoch) && (response.generation == 0 ||
		response.generation == a.m.gen && a.receipt(response.family))
}

func (a *Attachment) currentLocked(epoch uint64) bool {
	return a.m.cur == a && a.m.epoch == epoch && a.ctx.Err() == nil && !a.looped.Load()
}

func (a *Attachment) isPeerLocked(addr netip.Addr) bool {
	_, ok := a.m.peerIPs[addr.Unmap()]
	return ok
}
