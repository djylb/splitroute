package splitroute

import (
	"context"
	"errors"
	"fmt"
	"iter"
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
	"github.com/djylb/lifecycle/backoff"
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
	// ttl: short enough to follow changes, long enough to spare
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
	Clock timeshim.Clock
	Log   *slog.Logger
	Geo   *geomatch.GeoData
	// OnLocal resolves using the system path outside the attached device.
	OnLocal ResolveFunc
	// OnQuery answers application-owned DNS names before normal resolution.
	OnQuery dnsx.Handler
	// OnGuard installs an egress guard. The engine serializes calls and
	// retries failures. On installation failure, OnGuard cleans up any partial state.
	OnGuard func(GuardOptions) (Guard, error)
	// OnClaim acquires exclusive ownership and removes stale routing and
	// guard state for the same instance before returning a release function.
	// On success release must be idempotent. On failure OnClaim owns cleanup.
	OnClaim func() (func(), error)
	// OnListenTCP opens an unmarked dual-stack wildcard TCP listener on a free port.
	OnListenTCP     func(context.Context) (net.Listener, error)
	PrivatePrefixes []netip.Prefix
	Policy          Settings
	MaxInflight     int
	MaxHostRoutes   int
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
	closeErr        error
	gErr            error
	cursor          CursorStore
	guard           Guard
	cur             *Attachment // the selected port
	local           ResolveFunc
	peerIPs         map[netip.Addr]struct{}
	tcpServer       *dnsx.Server
	listenTCP       func(context.Context) (net.Listener, error)
	log             *slog.Logger
	sem             chan struct{}
	geo             *geomatch.GeoData
	names           dnsx.Handler  // nil: none
	chg             chan struct{} // closed and replaced on each plan change
	baseOwner       *Attachment
	guardF          func(GuardOptions) (Guard, error)
	done            chan struct{}
	claimF          func() (func(), error)
	rules           *Rules
	pool            *fakePool                // fake-ip; nil otherwise
	hosts           map[netip.Addr]hostRoute // real-mode host routes
	conns           map[connKey]*connVal     // fake-ip: flows to translated addresses
	forward         map[connKey]*connVal     // original flow → its pinned translation
	gBackoff        *backoff.Backoff
	gRetry          *timeshim.ChanTimer
	sc              *lifecycle.Scope
	claimed         func() // releases the claim; nil: none held
	set             Settings
	peers           []netip.AddrPort
	privatePrefixes []netip.Prefix
	choice          Choice
	ends            []*Attachment // live ports, in attachment order
	base            Plan
	tcp             tcpState
	routeFloor      [2]uint64
	epoch           uint64
	maxHosts        int
	gen             uint64 // plan generation
	cursorMu        sync.Mutex
	mu              sync.Mutex
	gMu             sync.Mutex
	setMu           sync.Mutex // one Set at a time: the last compiled wins
	startMu         sync.Mutex
	hook            atomic.Bool // dns or reject ranges on: outbound packets are looked at
	fake            atomic.Bool // fake-ip on: inbound packets are looked at
	closed          bool
	// started: Start ran and the claim is held; host effects (the guard,
	// routing through the attached devices) exist only from then.
	started bool
	gBlock  bool // the open guard has the kill switch
}

type connKey struct {
	local, remote netip.AddrPort // remote: the exit side's address
	proto         uint8
}

type connVal struct {
	fake, real netip.Addr
	used       time.Time
}

type hostRoute struct {
	until      time.Time
	generation uint64
}

// ErrStarted reports a second successful start attempt.
var ErrStarted = errors.New("splitroute: already started")

// New validates the configuration and constructs the engine.
func New(c Config) (*Engine, error) {
	invalid := validateConfig(c)
	if len(invalid) != 0 {
		return nil, invalid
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
	m := &Engine{listenTCP: c.OnListenTCP, clock: c.Clock, local: c.OnLocal, privatePrefixes: slices.Clone(c.PrivatePrefixes), log: c.Log, geo: c.Geo, sem: make(chan struct{}, c.MaxInflight), maxHosts: c.MaxHostRoutes, chg: make(chan struct{}), done: make(chan struct{}), guardF: c.OnGuard, claimF: c.OnClaim, names: c.OnQuery, gBackoff: backoff.New(backoff.Config{Initial: guardRetryInitial, Max: guardRetryMax}, nil)}
	if err := m.applyLocked(c.Policy, nil); err != nil {
		return nil, err
	}
	return m, nil
}

func validateConfig(c Config) Errors {
	var invalid Errors
	if c.MaxInflight < 0 {
		invalid = append(invalid, &FieldError{Field: "MaxInflight", Err: errNonnegative})
	}
	if c.MaxHostRoutes < 0 {
		invalid = append(invalid, &FieldError{Field: "MaxHostRoutes", Err: errNonnegative})
	}
	if policyErrors, ok := errors.AsType[Errors](c.Policy.Validate()); ok {
		for _, e := range policyErrors {
			invalid = append(invalid, &FieldError{Field: "Policy." + e.Field, Err: e.Err})
		}
	}
	return invalid
}

// Start takes the host claim and enables routing and guard management in sc.
// Acquire any instance lock before calling Start. Call Close after a failed
// start to release the engine and close Done, or retry Start while it is open.
func (m *Engine) Start(sc *lifecycle.Scope, opts StartOptions) error {
	if sc == nil {
		return &FieldError{Field: "Scope", Err: errRequired}
	}
	if err := opts.Choice.validate(); err != nil {
		return err
	}
	m.startMu.Lock()
	defer m.startMu.Unlock()
	if err := m.prepareStart(opts); err != nil {
		return err
	}
	if m.listenTCP != nil {
		if err := m.startTCP(sc); err != nil {
			return err
		}
	}
	if err := m.claimRoutes(sc); err != nil {
		return err
	}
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

func (m *Engine) prepareStart(opts StartOptions) error {
	m.setMu.Lock()
	defer m.setMu.Unlock()
	m.mu.Lock()
	switch {
	case m.closed:
		m.mu.Unlock()
		return ErrClosed
	case m.started:
		m.mu.Unlock()
		return ErrStarted
	}
	p := m.pool
	m.mu.Unlock()
	if err := m.prepareFake(opts.Cursor, p); err != nil {
		return err
	}
	m.mu.Lock()
	m.cursor, m.choice = opts.Cursor, opts.Choice
	m.mu.Unlock()
	return nil
}

func (m *Engine) claimRoutes(sc *lifecycle.Scope) error {
	var release func()
	var err error
	if m.claimF != nil {
		release, err = m.claimF()
	}
	m.mu.Lock()
	if err != nil {
		m.gErr = err
		m.mu.Unlock()
		return errors.Join(fmt.Errorf("splitroute: claim routes: %w", err), m.stopTCP())
	}
	if m.closed {
		m.mu.Unlock()
		if release != nil {
			release()
		}
		return errors.Join(ErrClosed, m.stopTCP())
	}
	m.sc, m.started, m.claimed = sc, true, release
	m.reselectLocked()
	m.mu.Unlock()
	return nil
}

// prepareFake reserves before publishing a new pool or starting the engine.
func (m *Engine) prepareFake(store CursorStore, p *fakePool) error {
	if store == nil || p == nil {
		return nil
	}
	m.cursorMu.Lock()
	defer m.cursorMu.Unlock()
	mark, err := store.LoadCursor(p.pool)
	if err != nil {
		return fmt.Errorf("splitroute: load fake-IP cursor: %w", err)
	}
	if mark.IsValid() && (!p.pool.Contains(mark) || mark.Less(p.dns.Next())) {
		return fmt.Errorf("%w for %s", errInvalidCursor, p.pool)
	}
	m.mu.Lock()
	want := p.resume(mark)
	m.mu.Unlock()
	if !want.IsValid() {
		return nil
	}
	if err := store.SaveCursor(p.pool, want); err != nil {
		return fmt.Errorf("splitroute: reserve fake-IP cursor: %w", err)
	}
	m.mu.Lock()
	p.saved(want)
	m.mu.Unlock()
	return nil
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
// An error can mean system routing or guard state remains. Run the same
// instance's claim cleanup before enabling routing again. Repeated calls
// return the same terminal cleanup result.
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

// Done closes after the engine finishes its cleanup attempt.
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
// fake-ip mappings stay unless the DNS mode or pool changes. A new fake-IP
// pool with a CursorStore loads and reserves its cursor before publication;
// updates that keep the pool do not access the store.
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
	skipped := make(map[string]bool, len(m.rules.skipped))
	for _, rule := range m.rules.skipped {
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
	for _, r := range rs.skipped {
		m.log.Warn("splitroute: rule skipped: its geodata file is missing", "rule", r)
	}
	if rs.geoIPDropped > 0 {
		m.log.Warn("splitroute: GEOIP ranges past GeoIPRoutesMax are left out", "routes", rs.geoIPRoutes, "dropped", rs.geoIPDropped)
	}
	m.mu.Lock()
	store, pool := m.cursor, m.pool
	m.mu.Unlock()
	if s.DNS != DNSFakeIP {
		pool = nil
	} else if pool == nil || pool.pool != s.Prefix() {
		pool = newFakePool(s.Prefix())
		if err := m.prepareFake(store, pool); err != nil {
			return err
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return ErrClosed
	}
	m.pool = pool
	s.Include, s.Exclude, s.Rules = slices.Clone(s.Include), slices.Clone(s.Exclude), slices.Clone(s.Rules)
	s.DNSListen = cloneDNSEndpoints(s.DNSListen)
	m.set, m.rules = s, rs
	m.invalidateLocked()
	m.reselectLocked()
	return nil
}

func (m *Engine) invalidateLocked() {
	m.epoch++
	m.hosts = make(map[netip.Addr]hostRoute)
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

// reselectLocked picks the named egress or the first attached device after Start.
func (m *Engine) reselectLocked() {
	via := m.viaLocked()
	prev := m.cur
	m.cur = nil
	for _, a := range m.ends {
		if m.started && (via == "" || a.end.Name == via) && a.sc.Context().Err() == nil {
			m.cur = a
			break
		}
	}
	if m.cur != prev {
		m.invalidateLocked()
	}

	m.fake.Store(m.pool != nil)
	m.hook.Store(m.needsPacketHookLocked(via))
	if via == "" {
		m.gErr = nil
	}
	m.changeBaseLocked()
}

func (m *Engine) needsPacketHookLocked(via string) bool {
	return len(m.peers) > 0 || via != "" || m.set.DNS != DNSOff || len(m.rules.reject) > 0
}

// viaLocked returns the selected egress name, if any.
func (m *Engine) viaLocked() string {
	switch m.choice.Mode {
	case ChoiceOff:
		return ""
	case ChoiceUse:
		return m.choice.Port
	case ChoicePolicy:
		return m.set.Exit
	}
	// Unreachable: Choice.validate rejects unknown modes.
	return m.set.Exit
}

// syncGuard brings the exit guard to what the settings want (an exit in
// use; the kill switch unless turned off): opened, changed in place
// (SetBlock: the DNS capture stays, no window of the old state removed
// before the new one is up) or closed. Its system calls run outside
// m.mu, one at a time. A failure keeps the guard as it was, is reported
// (exit state unguarded while none is open) and retried with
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
	result := m.reconcileGuard(on, block, g, gBlock)
	g, gBlock, err := result.guard, result.block, result.err
	m.mu.Lock()
	defer m.mu.Unlock()
	m.guard, m.gBlock = g, gBlock
	if err == nil {
		m.gErr = nil
		m.gBackoff.Reset()
		return
	}
	m.gErr = err
	m.log.Error("splitroute: exit guard not as configured: DNS capture or the kill switch may not be enforced; retrying", "err", err, "guard_open", g != nil, "kill_switch", gBlock)
	m.retryGuardLocked()
}

type guardResult struct {
	guard Guard
	err   error
	block bool
}

func (m *Engine) reconcileGuard(on, block bool, g Guard, gBlock bool) guardResult {
	var err error
	switch {
	case !on && g != nil:
		err = g.Close()
		if err == nil {
			g = nil
		}
	case on && g == nil:
		return m.openGuard(block)
	case on && gBlock != block:
		if err = g.SetBlock(GuardOptions{Block: block}); err == nil {
			gBlock = block
		}
	}
	return guardResult{guard: g, block: gBlock, err: err}
}

func (m *Engine) openGuard(block bool) guardResult {
	g, err := m.guardF(GuardOptions{Block: block})
	if err != nil && g != nil {
		err = errors.Join(err, g.Close())
		g = nil
	}
	if g == nil && err == nil {
		err = ErrNoGuard
	}
	return guardResult{guard: g, block: block, err: err}
}

func (m *Engine) retryGuardLocked() {
	if m.gRetry == nil && m.sc != nil {
		t := timeshim.NewTimer(m.clock, m.gBackoff.Next())
		m.gRetry = t
		if m.sc.Go("splitroute.guard.retry", func(ctx context.Context) error {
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

// changeBaseLocked updates route prerequisites independently for each family.
func (m *Engine) changeBaseLocked() {
	next := m.basePlanLocked()
	for _, f := range []Family{IPv4, IPv6} {
		if m.cur != m.baseOwner || !sameFamilyRoutes(m.base, next, f) {
			m.routeFloor[familyIndex(f)] = m.gen + 1
		}
	}
	m.base, m.baseOwner = next, m.cur
	m.changedLocked()
}

func sameFamilyRoutes(a, b Plan, f Family) bool {
	v6 := f == IPv6
	equalPrefixes := func(left, right []netip.Prefix) bool {
		return slices.EqualFunc(
			slices.Collect(familyValues(left, v6, netip.Prefix.Addr)),
			slices.Collect(familyValues(right, v6, netip.Prefix.Addr)),
			func(a, b netip.Prefix) bool { return a.Masked() == b.Masked() },
		)
	}
	return a.Global == b.Global && a.LANTunnel == b.LANTunnel &&
		equalPrefixes(a.Include, b.Include) && equalPrefixes(a.Exclude, b.Exclude) &&
		equalPrefixes(a.Extra, b.Extra) &&
		slices.Equal(slices.Collect(familyValues(a.TransportPeers, v6, netip.AddrPort.Addr)),
			slices.Collect(familyValues(b.TransportPeers, v6, netip.AddrPort.Addr)))
}

func familyValues[T any](values []T, ipv6 bool, addr func(T) netip.Addr) iter.Seq[T] {
	return func(yield func(T) bool) {
		for _, v := range values {
			if addr(v).Is6() == ipv6 && !yield(v) {
				return
			}
		}
	}
}

func (m *Engine) basePlanLocked() Plan {
	s, rs := m.set, m.rules
	p := Plan{TransportPeers: slices.Clone(m.peers), Global: s.Global || m.viaLocked() != "", LANTunnel: s.LANTunnel}
	p.Include = slices.Concat(s.Include, rs.tunnel, rs.reject)
	p.Exclude = slices.Concat(s.Exclude, rs.direct)
	for _, peer := range m.peers {
		ip := peer.Addr()
		p.Exclude = append(p.Exclude, netip.PrefixFrom(ip, ip.BitLen()))
	}
	var fake netip.Prefix
	if s.DNS == DNSFakeIP {
		fake = s.Prefix()
		p.Extra = append(p.Extra, fake)
	}
	if endpoints := s.dnsEndpoints(); len(endpoints) != 0 {
		seen := make(map[netip.Addr]bool, len(endpoints))
		for _, endpoint := range endpoints {
			ip := endpoint.Addr()
			if seen[ip] {
				continue
			}
			seen[ip] = true
			p.DNS = append(p.DNS, ip)
			if !fake.Contains(ip) {
				p.Extra = append(p.Extra, netip.PrefixFrom(ip, ip.BitLen()))
			}
		}
	}
	p.Extra = m.tcpRoutesLocked(p.Extra)
	return p
}

func (m *Engine) tcpRoutesLocked(extra []netip.Prefix) []netip.Prefix {
	if m.tcp.port != 0 && (m.set.DNS != DNSOff || m.viaLocked() != "") {
		for _, a := range []netip.Addr{m.tcpSource(IPv4), m.tcpSource(IPv6)} {
			prefix := netip.PrefixFrom(a, a.BitLen())
			if !slices.Contains(extra, prefix) {
				extra = append(extra, prefix)
			}
		}
	}
	return extra
}

func (m *Engine) plan(a *Attachment) Plan {
	m.mu.Lock()
	defer m.mu.Unlock()
	if a != m.cur || a.sc.Context().Err() != nil || a.looped.Load() {
		return Plan{}
	}
	p := m.base
	p.Generation = m.gen
	p.Include, p.Exclude, p.DNS = slices.Clone(p.Include), slices.Clone(p.Exclude), slices.Clone(p.DNS)
	p.Extra, p.TransportPeers = slices.Clone(p.Extra), slices.Clone(p.TransportPeers)
	for _, addr := range slices.SortedFunc(maps.Keys(m.hosts), netip.Addr.Compare) {
		p.Extra = append(p.Extra, netip.PrefixFrom(addr, addr.BitLen()))
	}
	return p
}

// Attach connects a device to the engine. Only the selected port gets
// a routing plan. The attachment's workers run in a child of sc.
func (m *Engine) Attach(sc *lifecycle.Scope, end Port) (*Attachment, error) {
	if sc == nil {
		return nil, &FieldError{Field: "Scope", Err: errRequired}
	}
	child, err := sc.Child("splitroute", lifecycle.Isolate(func(err error) { m.log.Warn("splitroute: attachment worker", "err", err) }))
	if err != nil {
		return nil, fmt.Errorf("splitroute: attach: %w", err)
	}
	a := &Attachment{m: m, end: end, sc: child}
	if end.OnInject != nil {
		a.injections = make(chan packetInjection, cap(m.sem))
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		child.Close(nil)
		return nil, ErrClosed
	}
	m.ends = append(m.ends, a)
	m.reselectLocked()
	m.mu.Unlock()
	if err := child.Go("splitroute.sweep", func(ctx context.Context) error {
		defer a.unregister()
		a.sweep(ctx)
		return nil
	}); err != nil {
		a.Close()
		return nil, fmt.Errorf("splitroute: attach: %w", err)
	}
	if end.OnInject != nil {
		if err := child.Go("splitroute.inject", a.injectLoop); err != nil {
			a.Close()
			return nil, fmt.Errorf("splitroute: attach: %w", err)
		}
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

// Attachment handles packets and route updates for one device.
type Attachment struct {
	m          *Engine
	injections chan packetInjection
	sc         *lifecycle.Scope
	acked      chan struct{} // closed when applied advances
	end        Port
	receipts   [2]routeReadback // guarded by the engine state lock
	attempted  atomic.Uint64    // latest generation processed by the device watcher
	ack        sync.Mutex
	looped     atomic.Bool
}

// Plan returns a copy of the current routing plan.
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
		case <-a.sc.Done():
			if ctx.Err() == nil {
				onChange()
			}
			return
		case <-ch:
		}
	}
}

type routeReadback struct {
	receipt RouteReceipt
	latest  uint64
}

// Ack publishes a family's latest readiness and route readback. Serialize
// observations of each family at the device. An older verified generation
// cannot overwrite a newer one, and a zero generation withdraws verification
// immediately. Reports for future generations and detached ports are ignored.
func (a *Attachment) Ack(f Family, receipt RouteReceipt) {
	if f != IPv4 && f != IPv6 {
		return
	}
	m := a.m
	m.mu.Lock()
	defer m.mu.Unlock()
	if a.sc.Context().Err() != nil || a.looped.Load() || receipt.Generation > m.gen {
		return
	}
	state := &a.receipts[familyIndex(f)]
	if receipt.Generation != 0 {
		if receipt.Generation < state.latest {
			return
		}
		state.latest = receipt.Generation
	}
	state.receipt = receipt
}

func familyIndex(f Family) int {
	if f == IPv6 {
		return 1
	}
	return 0
}

func (a *Attachment) receiptLocked(f Family, now time.Time) RouteReceipt {
	r := a.receipts[familyIndex(f)].receipt
	if a.sc.Context().Err() != nil || a.looped.Load() || r.Err != nil ||
		!r.ValidUntil.IsZero() && !now.Before(r.ValidUntil) {
		return RouteReceipt{}
	}
	return r
}

func (a *Attachment) readyLocked(f Family, now time.Time) bool {
	r := a.receiptLocked(f, now)
	return r.Ready || r.Generation != 0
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
		case <-a.sc.Done():
			return
		}
	}
}

type packetInjection struct {
	data  []byte
	epoch uint64
}

func (a *Attachment) injectLoop(ctx context.Context) error {
	for {
		select {
		case <-ctx.Done():
			return nil
		case packet := <-a.injections:
			a.m.mu.Lock()
			valid := a.currentLocked(packet.epoch)
			a.m.mu.Unlock()
			if valid {
				a.end.OnInject(packet.data)
			}
		}
	}
}

func (a *Attachment) injectPacket(b []byte, epoch uint64) {
	select {
	case a.injections <- packetInjection{data: b, epoch: epoch}:
	default: // the device cannot keep up
	}
}

// Outbound intercepts DNS traffic, translates fake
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
	return a.outboundFlow(b, f)
}

func (a *Attachment) outboundFlow(b []byte, f pkt.Flow) Verdict {
	m, dst := a.m, f.Dst.Addr()
	now := m.clock.Now()
	m.mu.Lock()
	if a.looped.Load() {
		m.mu.Unlock()
		return Drop
	}
	if a != m.cur || a.sc.Context().Err() != nil {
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
	if handled, inject := a.outboundTCPLocked(b, f, now); handled {
		epoch := m.epoch
		m.mu.Unlock()
		if inject && a.injections != nil {
			a.injectPacket(slices.Clone(b), epoch)
		}
		return Drop
	}
	return a.outboundExitLocked(b, f, now)
}

// outboundExitLocked releases the engine lock before returning.
func (a *Attachment) outboundExitLocked(b []byte, f pkt.Flow, now time.Time) Verdict {
	m := a.m
	if f.Proto == pkt.ProtoUDP && m.capturesDNSLocked(f.Dst) {
		epoch := m.epoch
		m.mu.Unlock()
		a.answerAsync(b, epoch)
		return Drop
	}
	if m.viaLocked() != "" {
		// Exit policy blocks unverified families.
		if !a.routedLocked(family(f.Dst.Addr().Is6()), now) {
			epoch := m.epoch
			m.mu.Unlock()
			a.injectUnreachable(b, epoch)
			return Drop
		}
	}
	return a.outboundPolicyLocked(b, f, now)
}

func (m *Engine) capturesDNSLocked(dst netip.AddrPort) bool {
	if dst.Port() == dnsPort && m.viaLocked() != "" {
		return true
	}
	if m.set.DNS == DNSOff {
		return false
	}
	if len(m.set.DNSListen) == 0 {
		return dst == m.set.defaultDNSEndpoint()
	}
	return slices.Contains(m.set.DNSListen, dst)
}

func (a *Attachment) injectUnreachable(b []byte, epoch uint64) {
	if a.injections != nil {
		if u := pkt.Unreachable(b); u != nil {
			a.injectPacket(u, epoch)
		}
	}
}

// outboundPolicyLocked releases the engine lock before returning.
func (a *Attachment) outboundPolicyLocked(b []byte, f pkt.Flow, now time.Time) Verdict {
	m, dst := a.m, f.Dst.Addr()
	defer m.mu.Unlock()
	// The default DNS address has always been reserved for interception.
	if m.set.DNS != DNSOff && len(m.set.DNSListen) == 0 && dst == m.set.DNSAddr() {
		return Drop
	}
	if m.pool != nil && m.pool.pool.Contains(dst) {
		return a.translateFakeLocked(b, f, now)
	}
	if action, _ := m.rules.IP(dst); action == Reject {
		return Drop
	}
	return Pass
}

func (a *Attachment) translateFakeLocked(b []byte, f pkt.Flow, now time.Time) Verdict {
	m, dst := a.m, f.Dst.Addr()
	if !a.routedLocked(IPv4, now) {
		return Drop
	}
	e := m.pool.get(dst, now)
	if e == nil || !e.real.IsValid() || a.isPeerLocked(e.real) {
		return Drop // not a current mapping: never leaves as a fake address
	}
	original := connKey{proto: f.Proto, local: f.Src, remote: f.Dst}
	v := m.forward[original]
	if v == nil {
		k := connKey{proto: f.Proto, local: f.Src, remote: netip.AddrPortFrom(e.real, f.Dst.Port())}
		if m.conns[k] != nil {
			return Drop
		}
		v = &connVal{fake: dst, real: e.real, used: now}
		m.conns[k], m.forward[original] = v, v
		e.flows++
	}
	if a.isPeerLocked(v.real) {
		return Drop
	}
	v.used = now
	pkt.RewriteAddr(b, true, v.real)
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
	if a != m.cur || a.sc.Context().Err() != nil || a.isPeerLocked(f.Src.Addr()) {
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
func (a *Attachment) sweep(ctx context.Context) {
	m := a.m
	for {
		if err := timeshim.Sleep(ctx, m.clock, sweepEvery); err != nil {
			return
		}
		now := m.clock.Now()
		m.mu.Lock()
		m.tcp.expire(now)
		n := len(m.hosts)
		maps.DeleteFunc(m.hosts, func(_ netip.Addr, route hostRoute) bool { return !now.Before(route.until) })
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
	if err := a.sc.Go("splitroute.dns", func(ctx context.Context) error {
		defer func() { <-a.m.sem }()
		if response := a.answer(ctx, q, epoch); response.data != nil {
			a.m.mu.Lock()
			valid := a.responseValidLocked(epoch, response)
			a.m.mu.Unlock()
			if valid {
				a.end.OnInject(pkt.UDPPacket(dst, src, dnsx.LimitUDP(q, response.data)))
			}
		}
		return nil
	}); err != nil {
		<-a.m.sem
	}
}

func (a *Attachment) saveFakeAsync(p *fakePool, want netip.Addr) {
	if want.IsValid() {
		_ = a.sc.Go("splitroute.dns", func(context.Context) error {
			a.m.saveFake(p, want)
			return nil
		})
	}
}

type dnsResponse struct {
	data       []byte
	hosts      []netip.Addr
	generation uint64
	family     Family
}

func reply(x dnsx.Query, code dnsx.RCode, records []dnsx.Record) dnsResponse {
	return dnsResponse{data: dnsx.Reply(x, code, records)}
}

func addressRecords(x dnsx.Query, addrs []netip.Addr, ttl time.Duration) []dnsx.Record {
	name := x.Name + "."
	var records []dnsx.Record
	for _, addr := range addrs {
		addr = addr.Unmap()
		if !matchesAddressType(x.Type, addr) {
			continue
		}
		records = append(records, dnsx.Record{Name: name, Type: x.Type, TTL: ttl, Data: addr.AsSlice()})
	}
	return records
}

func matchesAddressType(typ dnsx.Type, addr netip.Addr) bool {
	return typ == dnsx.TypeA && addr.Is4() || typ == dnsx.TypeAAAA && addr.Is6() && !addr.Is4In6()
}

func routeReply(x dnsx.Query, records []dnsx.Record, generation uint64) dnsResponse {
	r := reply(x, dnsx.RCodeOK, records)
	if len(records) > 0 {
		r.generation, r.family = generation, family(x.Type == dnsx.TypeAAAA)
	}
	return r
}

// answer is the response to DNS message q; nil: none.
func (a *Attachment) answer(ctx context.Context, q []byte, epoch uint64) dnsResponse {
	x, rc, ok := dnsx.ParseQuery(q)
	if !ok {
		return dnsResponse{}
	}
	if rc != 0 {
		return reply(x, rc, nil)
	}
	m := a.m
	m.mu.Lock()
	if !a.currentLocked(epoch) {
		m.mu.Unlock()
		return dnsResponse{}
	}
	act, _ := m.rules.Name(x.Name)
	mode, exit := m.set.DNS, m.viaLocked() != ""
	m.mu.Unlock()
	if !exit && m.names != nil {
		if r, ok := m.names(q); ok {
			return dnsResponse{data: r} // a private name, or NXDOMAIN under its suffix
		}
	}
	return a.answerQuery(ctx, x, epoch, act, mode, exit)
}

func (a *Attachment) answerQuery(ctx context.Context, x dnsx.Query, epoch uint64, act Action, mode DNSMode, exit bool) dnsResponse {
	switch {
	case act == Reject:
		return reply(x, dnsx.RCodeNXDomain, nil)
	case x.Type != dnsx.TypeA && x.Type != dnsx.TypeAAAA:
		return reply(x, dnsx.RCodeOK, nil)
	case act == Tunnel && mode == DNSFakeIP:
		return a.answerFake(ctx, x, epoch)
	case exit:
		// Using an exit every name is resolved on the exit side: the
		// host's resolver would be asked through the captured port 53
		// again, and must not leak past the exit.
		return a.answerExit(ctx, x)
	}
	return a.answerLocal(ctx, x, act, epoch)
}

func (a *Attachment) answerLocal(ctx context.Context, x dnsx.Query, act Action, epoch uint64) dnsResponse {
	addrs, rc := a.local(ctx, x.Name)
	if rc != 0 {
		return reply(x, rc, nil)
	}
	if act == Tunnel { // real mode: host routes into the device first
		addrs = slices.DeleteFunc(addrs, func(ip netip.Addr) bool {
			return !matchesAddressType(x.Type, ip)
		})
		routed, gen := a.routeHosts(addrs, epoch)
		r := routeReply(x, addressRecords(x, routed, realTTL), gen)
		r.hosts = routed
		return r
	}
	return reply(x, dnsx.RCodeOK, addressRecords(x, addrs, realTTL))
}

// answerFake answers a tunnel name with its fake address once the exit
// side resolved it (an IPv4 address: the pool is IPv4; other types get
// an empty answer).
func (a *Attachment) answerFake(ctx context.Context, x dnsx.Query, epoch uint64) dnsResponse {
	version := a.routeGeneration(IPv4)
	if x.Type != dnsx.TypeA || version == 0 {
		return reply(x, dnsx.RCodeOK, nil)
	}
	m := a.m
	now := m.clock.Now()
	m.mu.Lock()
	if m.pool == nil || !a.currentLocked(epoch) {
		m.mu.Unlock()
		return reply(x, dnsx.RCodeServFail, nil)
	}
	p := m.pool
	e := p.lookup(x.Name, now)
	if e == nil {
		want := p.want
		m.mu.Unlock()
		a.saveFakeAsync(p, want)
		m.log.Warn("splitroute: fake-IP allocation unavailable", "pool", p.pool)
		return reply(x, dnsx.RCodeServFail, nil)
	}
	fake := e.addr
	result := a.resolveFakeLocked(ctx, p, e, epoch, now)
	if !result.resolved {
		if result.canceled {
			return dnsResponse{}
		}
		return reply(x, result.code, nil)
	}
	if a.routeGeneration(IPv4) != version {
		return reply(x, dnsx.RCodeOK, nil)
	}
	return routeReply(x, addressRecords(x, []netip.Addr{fake}, FakeTTL), version)
}

type fakeResolution struct {
	code     dnsx.RCode
	resolved bool
	canceled bool
}

// resolveFakeLocked releases the engine lock and resolves stale mappings.
func (a *Attachment) resolveFakeLocked(ctx context.Context, p *fakePool, e *fakeEntry, epoch uint64, now time.Time) fakeResolution {
	m := a.m
	fresh := a.freshFakeLocked(e, now)
	if !fresh && e.resolving != nil {
		return a.waitFakeLocked(ctx, p, e, epoch)
	}
	if !fresh {
		e.resolving = make(chan struct{})
	}
	want := p.want
	m.mu.Unlock()
	a.saveFakeAsync(p, want)
	if fresh {
		return fakeResolution{resolved: true}
	}
	code, err := a.exit(ctx, e.name, e, epoch)
	m.mu.Lock()
	close(e.resolving)
	e.resolving = nil
	m.mu.Unlock()
	return fakeResolution{code: code, resolved: err == nil}
}

// waitFakeLocked releases the engine lock while another worker resolves e.
func (a *Attachment) waitFakeLocked(ctx context.Context, p *fakePool, e *fakeEntry, epoch uint64) fakeResolution {
	m := a.m
	pending := e.resolving
	m.mu.Unlock()
	select {
	case <-pending:
	case <-ctx.Done():
		return fakeResolution{canceled: true}
	}
	m.mu.Lock()
	fresh := a.currentLocked(epoch) && m.pool == p && p.byName[e.name] == e && a.freshFakeLocked(e, m.clock.Now())
	m.mu.Unlock()
	return fakeResolution{code: dnsx.RCodeServFail, resolved: fresh}
}

func (a *Attachment) freshFakeLocked(e *fakeEntry, now time.Time) bool {
	return e.real.IsValid() && !a.isPeerLocked(e.real) && now.Before(e.expires)
}

// exit resolves name on the exit side and records its first IPv4
// address for fake; the dnsx.RCode of a failure.
func (a *Attachment) exit(ctx context.Context, name string, e *fakeEntry, epoch uint64) (dnsx.RCode, error) {
	ctx, cancel := timeshim.WithTimeout(ctx, a.m.clock, resolveTimeout)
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
		return dnsx.RCodeOK, errNoIPv4 // an empty answer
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
func (a *Attachment) local(parent context.Context, name string) ([]netip.Addr, dnsx.RCode) {
	ctx, cancel := timeshim.WithTimeout(parent, a.m.clock, resolveTimeout)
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
		if ctx.Err() != nil && parent.Err() == nil {
			a.m.log.Warn("splitroute: the host's resolver did not answer; it must not point at the engine DNS address", "name", name)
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
	now := m.clock.Now()
	m.mu.Lock()
	if !a.currentLocked(epoch) || len(addrs) == 0 {
		m.mu.Unlock()
		return nil, 0
	}
	f := family(addrs[0].Is6())
	needed := a.addHostRoutesLocked(addrs, f, now)
	pending := a.receiptLocked(f, now).Generation < needed
	m.mu.Unlock()
	if pending {
		a.waitAttempt(needed)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	now = m.clock.Now()
	if !a.currentLocked(epoch) || !a.routedLocked(f, now) {
		return nil, 0
	}
	verified := a.receiptLocked(f, now).Generation
	needed = m.routeFloor[familyIndex(f)]
	return slices.DeleteFunc(addrs, func(ip netip.Addr) bool {
		r, present := m.hosts[ip]
		if !present || r.generation > verified || !now.Before(r.until) {
			return true
		}
		needed = max(needed, r.generation)
		return false
	}), needed
}

func (a *Attachment) addHostRoutesLocked(addrs []netip.Addr, f Family, now time.Time) uint64 {
	m := a.m
	needed := m.routeFloor[familyIndex(f)]
	added := false
	for _, ip := range addrs {
		if a.isPeerLocked(ip) {
			continue
		}
		r, ok := m.hosts[ip]
		if !ok {
			if len(m.hosts) >= m.maxHosts {
				continue
			}
			r.generation = m.gen + 1
			added = true
		}
		r.until = now.Add(hostLife)
		m.hosts[ip] = r
		needed = max(needed, r.generation)
	}
	if added {
		m.changedLocked()
	}
	return needed
}

// routedLocked reports whether the selected device verified the required base routes.
func (a *Attachment) routedLocked(f Family, now time.Time) bool {
	return a == a.m.cur && a.receiptLocked(f, now).Generation >= a.m.routeFloor[familyIndex(f)]
}

func (a *Attachment) routeGeneration(f Family) uint64 {
	a.m.mu.Lock()
	defer a.m.mu.Unlock()
	if a.routedLocked(f, a.m.clock.Now()) {
		return a.m.routeFloor[familyIndex(f)]
	}
	return 0
}

// answerExit answers x with the exit side's resolution (an exit in use):
// the addresses of the dnsx.Query's family; none of IPv6 when the exit
// carries no IPv6.
func (a *Attachment) answerExit(ctx context.Context, x dnsx.Query) dnsResponse {
	version := a.routeGeneration(family(x.Type == dnsx.TypeAAAA))
	if x.Type != dnsx.TypeA && x.Type != dnsx.TypeAAAA || version == 0 {
		return reply(x, dnsx.RCodeOK, nil)
	}
	ctx, cancel := timeshim.WithTimeout(ctx, a.m.clock, resolveTimeout)
	defer cancel()
	if a.end.OnResolve == nil {
		return reply(x, dnsx.RCodeServFail, nil)
	}
	addrs, ttl, err := a.end.OnResolve(ctx, x.Name)
	if err = errors.Join(err, ctx.Err()); err != nil {
		if errors.Is(err, ErrRefused) {
			return reply(x, dnsx.RCodeRefused, nil)
		}
		return reply(x, dnsx.RCodeServFail, nil)
	}
	if a.routeGeneration(family(x.Type == dnsx.TypeAAAA)) != version {
		return reply(x, dnsx.RCodeOK, nil)
	}
	return routeReply(x, addressRecords(x, addrs, clampTTL(ttl)), version)
}

// clampTTL bounds an upstream ttl to [minTTL, maxTTL].
func clampTTL(d time.Duration) time.Duration { return min(max(d, minTTL), maxTTL) }

func (a *Attachment) responseValidLocked(epoch uint64, response dnsResponse) bool {
	if !a.currentLocked(epoch) {
		return false
	}
	if response.generation == 0 {
		return true
	}
	now := a.m.clock.Now()
	r := a.receiptLocked(response.family, now)
	if !a.routedLocked(response.family, now) || r.Generation < response.generation {
		return false
	}
	for _, ip := range response.hosts {
		h, ok := a.m.hosts[ip]
		if !ok || h.generation > r.Generation || !now.Before(h.until) {
			return false
		}
	}
	return true
}

func (a *Attachment) currentLocked(epoch uint64) bool {
	return a.m.cur == a && a.m.epoch == epoch && a.sc.Context().Err() == nil && !a.looped.Load()
}

func (a *Attachment) isPeerLocked(addr netip.Addr) bool {
	_, ok := a.m.peerIPs[addr.Unmap()]
	return ok
}
