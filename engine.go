package splitroute

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"iter"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strings"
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

// Defaults for DNS concurrency and real-mode host routes.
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
	// OnQuery answers application-owned DNS names before rules, the active
	// exit and normal resolution; a claimed answer is returned unchanged.
	OnQuery dnsx.Handler
	// OnUnclaimedQuery can answer other application names after the engine
	// checks attachment claims for fake-IP mode.
	OnUnclaimedQuery dnsx.Handler
	// OnDNSOwner reuses a host-managed suffix selector in fake-IP mode.
	// Return the winning port's declaration and ID with a revocation channel.
	// A nil channel means no suffix claims the name. Closing the channel
	// invalidates its fake-IP mappings and flows. The engine calls it without
	// holding its state lock.
	OnDNSOwner func(name string) (declaration string, id int64, revoked <-chan struct{})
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
	// MaxInflight limits concurrent DNS queries. Zero selects 256.
	MaxInflight int
	// MaxHostRoutes limits real-mode name/address associations across all
	// addresses. Zero selects 65536. Direct answers need no route.
	MaxHostRoutes int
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
	names           dnsx.Handler // nil: none
	unclaimed       dnsx.Handler
	dnsOwner        func(string) (string, int64, <-chan struct{})
	chg             chan struct{} // closed and replaced on each plan change
	guardF          func(GuardOptions) (Guard, error)
	done            chan struct{}
	claimF          func() (func(), error)
	rules           policyMatch
	pool            *fakePool                // fake-ip; nil otherwise
	hosts           map[netip.Addr]hostRoute // real-mode host routes
	conns           map[connKey]*connVal     // fake-ip: flows to translated addresses
	fragments       map[fragmentID]fragmentRef
	forward         map[connKey]*connVal // original flow → its pinned translation
	gBackoff        *backoff.Backoff
	gRetry          *timeshim.ChanTimer
	gLogged         string // the guard failure last logged; a repeat is not
	sc              *lifecycle.Scope
	claimed         func() // releases the claim; nil: none held
	set             Settings
	peers           []netip.AddrPort
	privatePrefixes []netip.Prefix
	choice          Choice
	ends            []*Attachment // live ports, in attachment order
	order           map[string]int
	base            Plan
	tcp             tcpState
	fragmentSerial  uint64
	epoch           uint64
	maxHosts        int
	hostCount       int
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
	started     bool
	hostLimited bool
	gBlock      bool // the open guard has the kill switch
}

type connKey struct {
	owner         *Attachment
	local, remote netip.AddrPort // remote: the exit side's address
	proto         uint8
}

// A forwardState is shared by packets validated under the same owner
// route. Under m.mu, discard it whenever the epoch, route or membership
// of a queued flow can change. A new pointer distinguishes even a route
// withdrawn and restored with the same deadline.
type forwardState struct {
	validUntil time.Time
	epoch      uint64
}

type fakePacket struct {
	flow  *connVal
	state *forwardState
	data  []byte
}

// Only call after forwardFake has verified the flow and IPv4 route.
func (a *Attachment) forwardStateLocked() *forwardState {
	state := a.fwdState.Load()
	if state == nil {
		state = &forwardState{epoch: a.m.epoch, validUntil: a.receipts[0].receipt.ValidUntil}
		a.fwdState.Store(state)
	}
	return state
}

func (a *Attachment) validForward(packet fakePacket, now time.Time) bool {
	s, v := packet.state, packet.flow
	if a.fwdState.Load() == s {
		// forwardFake checked the route and maps under m.mu. Cancellation,
		// loop detection, revocation and time can change independently.
		return a.active() && v.live() && v.entry.authorized() && (s.validUntil.IsZero() || now.Before(s.validUntil)) && v.ingress.active()
	}
	// Another flow may have changed, or a new receipt may still cover us.
	m := a.m
	m.mu.Lock()
	defer m.mu.Unlock()
	return a.currentLocked(s.epoch) && m.validFakeFlowLocked(v, now)
}

func (a *Attachment) forwardLoop(ctx context.Context) error {
	for {
		select {
		case <-ctx.Done():
			return nil
		case packet := <-a.forwarding:
			if a.validForward(packet, a.m.clock.Now()) {
				a.end.OnForward(packet.data, packet.flow.target)
			}
		}
	}
}

type connVal struct {
	target       any
	done         <-chan struct{}
	lifetime     FlowLifetime
	used         time.Time
	ingress      *Attachment
	entry        *fakeEntry
	key, reverse connKey
}

type hostRoute struct {
	names             *hostNames
	owner             *Attachment
	directUntil       time.Time // direct answer sharing a full protected address
	until             time.Time
	epoch, generation uint64
	floor             uint64 // base route generation in which the DNS association was made
}

type policyMatch struct {
	matcher          Matcher
	builtin          *Rules
	bound            map[string][]netip.Prefix // explicit Exit prefixes by port name
	include, exclude []netip.Prefix
	rejects          bool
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
	m := &Engine{listenTCP: c.OnListenTCP, clock: c.Clock, local: c.OnLocal, privatePrefixes: slices.Clone(c.PrivatePrefixes), log: c.Log, geo: c.Geo, sem: make(chan struct{}, c.MaxInflight), maxHosts: c.MaxHostRoutes, chg: make(chan struct{}), done: make(chan struct{}), guardF: c.OnGuard, claimF: c.OnClaim, names: c.OnQuery, unclaimed: c.OnUnclaimedQuery, dnsOwner: c.OnDNSOwner, gBackoff: backoff.New(backoff.Config{Initial: guardRetryInitial, Max: guardRetryMax}, nil)}
	rules, err := prepareMatcher(c.Policy.Matcher)
	if err != nil {
		return nil, err
	}
	if err := m.applyLocked(c.Policy, rules, nil); err != nil {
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
	m.invalidateLocked()
	ends := m.ends
	for _, a := range ends {
		a.attached = false
	}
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

// SetPolicy applies new settings (a reload): the new plan takes effect at once.
// Existing fake addresses retire even when the pool stays the same. A new fake-IP
// pool with a CursorStore loads and reserves its cursor before publication;
// updates that keep the pool do not access the store.
func (m *Engine) SetPolicy(s Settings) error {
	if err := s.Validate(); err != nil {
		return err
	}
	rules, err := prepareMatcher(s.Matcher)
	if err != nil {
		return err
	}
	m.setMu.Lock()
	defer m.setMu.Unlock()
	if err := m.applyLocked(s, rules, nil); err != nil {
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
	if s.Matcher != nil {
		closed := m.closed
		m.mu.Unlock()
		if closed {
			return ErrClosed
		}
		return nil
	}
	skipped := make(map[string]bool, len(m.rules.builtin.skipped))
	for _, rule := range m.rules.builtin.skipped {
		skipped[rule] = true
	}
	m.mu.Unlock()
	if err := m.applyLocked(s, policyMatch{}, skipped); err != nil {
		return err
	}
	m.syncGuard()
	return nil
}

// prepareMatcher copies the host's route projections before taking any lock.
func prepareMatcher(matcher Matcher) (policyMatch, error) {
	if matcher == nil {
		return policyMatch{}, nil
	}
	tunnel := slices.Clone(matcher.Prefixes(Tunnel))
	reject := slices.Clone(matcher.Prefixes(Reject))
	direct := slices.Clone(matcher.Prefixes(Direct))
	for _, group := range []struct {
		prefixes []netip.Prefix
		action   Action
	}{{tunnel, Tunnel}, {reject, Reject}, {direct, Direct}} {
		for i, p := range group.prefixes {
			if !p.IsValid() || p.Addr().Is4In6() {
				return policyMatch{}, &FieldError{Field: fmt.Sprintf("Matcher.Prefixes(%s)[%d]", group.action, i), Err: errInvalidPrefix}
			}
			group.prefixes[i] = p.Masked()
		}
	}
	bound, err := exitPrefixes(matcher)
	if err != nil {
		return policyMatch{}, err
	}
	return policyMatch{matcher: matcher, bound: bound, include: append(tunnel, reject...), exclude: direct, rejects: len(reject) != 0}, nil
}

func exitPrefixes(matcher Matcher) (map[string][]netip.Prefix, error) {
	bound := make(map[string][]netip.Prefix)
	x, ok := matcher.(ExitPrefixer)
	if !ok {
		return bound, nil
	}
	for name, prefixes := range x.ExitPrefixes() {
		if name == "" {
			return nil, &FieldError{Field: "Matcher.ExitPrefixes", Err: errRequired}
		}
		out := make([]netip.Prefix, 0, len(prefixes))
		for i, p := range prefixes {
			if !p.IsValid() || p.Addr().Is4In6() {
				return nil, &FieldError{Field: fmt.Sprintf("Matcher.ExitPrefixes(%s)[%d]", name, i), Err: errInvalidPrefix}
			}
			out = append(out, p.Masked())
		}
		bound[name] = uniquePrefixes(out)
	}
	return bound, nil
}

// applyLocked compiles the built-in source if needed and publishes the policy.
// SetPolicy and RefreshGeo serialize publication with m.setMu.
func (m *Engine) applyLocked(s Settings, rules policyMatch, skipped map[string]bool) error {
	if rules.matcher == nil {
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
		rules = policyMatch{matcher: rs, builtin: rs, include: slices.Concat(rs.tunnel, rs.reject), exclude: rs.direct, rejects: len(rs.reject) != 0}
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
	retainHosts := s.DNS == DNSReal && m.set.DNS == DNSReal && (s.Matcher == nil) == (m.set.Matcher == nil) && s.Exit == m.set.Exit
	preserve := pool != nil && m.pool == pool && s.Matcher != nil && m.set.Matcher != nil
	m.pool = pool
	s.Include, s.Exclude, s.Rules = slices.Clone(s.Include), slices.Clone(s.Exclude), slices.Clone(s.Rules)
	s.DNSListen = cloneDNSEndpoints(s.DNSListen)
	m.set, m.rules = s, rules
	switch {
	case retainHosts:
		m.advanceEpochLocked()
	case preserve:
		m.advanceEpochLocked()
		clear(m.hosts)
		m.hostCount = 0
		m.invalidateFakeLocked(true)
	default:
		m.invalidateLocked()
	}
	m.reselectLocked()
	return nil
}

func (m *Engine) advanceEpochLocked() {
	m.epoch++
	m.hostLimited = false
	for _, a := range m.ends {
		a.fwdState.Store(nil)
	}
}

func (m *Engine) invalidateLocked() {
	m.advanceEpochLocked()
	m.hosts = make(map[netip.Addr]hostRoute)
	m.hostCount = 0
	m.invalidateFakeLocked(false)
}

func (m *Engine) invalidateFakeLocked(preserve bool) {
	if m.conns == nil {
		m.conns = make(map[connKey]*connVal)
		m.forward = make(map[connKey]*connVal)
	}
	if preserve {
		maps.DeleteFunc(m.forward, func(_ connKey, v *connVal) bool { return v.lifetime.done.Load() == nil || !v.live() })
	} else {
		clear(m.forward)
	}
	clear(m.fragments)
	if m.pool != nil {
		for _, e := range m.pool.byName {
			m.pool.retire(e)
		}
	}
}

// reselectLocked chooses the port that owns shared policy and DNS routes.
// If the named exit is lost, the remaining owner keeps the DNS and fake-IP routes.
func (m *Engine) reselectLocked() {
	via := m.viaLocked()
	prev := m.cur
	m.cur = nil
	for _, a := range m.ends {
		if !a.liveLocked() {
			continue
		}
		if m.cur == nil || a.end.Name == via && m.cur.end.Name != via ||
			(a.end.Name == via) == (m.cur.end.Name == via) && m.beforeLocked(a, m.cur) {
			m.cur = a
		}
	}
	if m.cur != prev {
		m.advanceEpochLocked()
	}
	m.fake.Store(m.pool != nil)
	m.hook.Store(m.needsPacketHookLocked(via))
	if via == "" {
		m.gErr = nil
	}
	m.changeBaseLocked()
}

// SetOrder publishes the host declaration sequence. Ports with the same
// declaration are ordered by ID. Unlisted names follow listed names.
func (m *Engine) SetOrder(names []string) {
	order := make(map[string]int, len(names))
	for i, name := range names {
		order[name] = i + 1
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if !maps.Equal(m.order, order) {
		m.order = order
		m.reselectLocked()
	}
}

// beforeLocked reports whether a precedes b in declaration order. Any
// attachment precedes no attachment (nil b), so callers seeding a search
// with a nil winner need no special case.
func (m *Engine) beforeLocked(a, b *Attachment) bool {
	if b == nil {
		return true
	}
	left, right := m.order[a.end.Declaration], m.order[b.end.Declaration]
	if left != right {
		return left != 0 && (right == 0 || left < right)
	}
	if a.end.Declaration != b.end.Declaration {
		return a.end.Declaration < b.end.Declaration
	}
	return a.end.ID < b.end.ID
}

func (m *Engine) needsPacketHookLocked(via string) bool {
	return len(m.peers) > 0 || via != "" || m.set.DNS != DNSOff || m.rules.rejects || m.set.Matcher != nil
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
// (exit state unguarded while none is open; logged once per distinct
// error) and retried with backoff, unless it is a permission denial:
// that is permanent until the settings change and sync again.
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
		m.gErr, m.gLogged = nil, ""
		m.gBackoff.Reset()
		return
	}
	m.gErr = err
	denied := errors.Is(err, fs.ErrPermission)
	if msg := err.Error(); msg != m.gLogged {
		m.gLogged = msg
		m.log.Error("splitroute: exit guard not as configured: DNS capture or the kill switch may not be enforced", "err", err, "guard_open", g != nil, "kill_switch", gBlock, "retry", !denied)
	}
	if !denied {
		m.retryGuardLocked()
	}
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
	m.base = m.basePlanLocked()
	for _, a := range m.ends {
		next := Plan{Include: a.claims.Include, Reach: a.claims.Reach}
		if a == m.cur {
			next = m.base
			next.Include = slices.Concat(next.Include, a.claims.Include)
			next.Reach = a.claims.Reach
		}
		next.Bound = m.rules.bound[a.end.Name]
		for _, f := range []Family{IPv4, IPv6} {
			idx := familyIndex(f)
			if a.routeFloor[idx] == 0 || !sameFamilyRoutes(a.plan, next, f) {
				a.routeFloor[idx] = m.gen + 1
				if f == IPv4 {
					a.fwdState.Store(nil)
				}
			}
		}
		a.plan = next
	}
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
		equalPrefixes(a.Include, b.Include) && equalPrefixes(a.Reach, b.Reach) && equalPrefixes(a.Bound, b.Bound) &&
		equalPrefixes(a.Exclude, b.Exclude) &&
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
	p := Plan{TransportPeers: slices.Clone(m.peers), Global: m.exitLocked() != nil || s.Global && m.viaLocked() == "", LANTunnel: s.LANTunnel}
	p.Include = slices.Concat(s.Include, rs.include)
	p.Exclude = slices.Concat(s.Exclude, rs.exclude)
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

func (m *Engine) planLocked(a *Attachment) Plan {
	if !a.liveLocked() {
		return Plan{}
	}
	p := a.plan
	p.Generation = m.gen
	p.Include, p.Reach, p.Exclude = slices.Clone(p.Include), slices.Clone(p.Reach), slices.Clone(p.Exclude)
	p.Bound = slices.Clone(p.Bound)
	p.DNS, p.Extra, p.TransportPeers = slices.Clone(p.DNS), slices.Clone(p.Extra), slices.Clone(p.TransportPeers)
	var hosts []netip.Addr
	for addr, r := range m.hosts {
		if r.owner == a {
			hosts = append(hosts, addr)
		}
	}
	slices.SortFunc(hosts, netip.Addr.Compare)
	for _, addr := range hosts {
		p.Extra = append(p.Extra, netip.PrefixFrom(addr, addr.BitLen()))
	}
	return p
}

// Attach connects a port with its own logical plan and workers in a child of sc.
func (m *Engine) Attach(sc *lifecycle.Scope, end Port) (*Attachment, error) {
	if sc == nil {
		return nil, &FieldError{Field: "Scope", Err: errRequired}
	}
	child, err := sc.Child("splitroute", lifecycle.Isolate(func(err error) { m.log.Warn("splitroute: attachment worker", "err", err) }))
	if err != nil {
		return nil, fmt.Errorf("splitroute: attach: %w", err)
	}
	if end.Declaration == "" {
		end.Declaration = end.Name
	}
	a := &Attachment{m: m, end: end, sc: child, claims: cloneClaims(end.Claims)}
	a.end.Claims = Claims{}
	if end.OnInject != nil {
		a.injections = make(chan packetInjection, cap(m.sem))
	}
	if end.OnForward != nil {
		a.forwarding = make(chan fakePacket, cap(m.sem))
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		child.Close(nil)
		return nil, ErrClosed
	}
	a.attached = true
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
	if end.OnForward != nil {
		if err := child.Go("splitroute.forward", a.forwardLoop); err != nil {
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
	if a.attached {
		a.attached = false
		m.revokeFakeLocked(a)
		for ip, r := range m.hosts {
			if r.owner == a {
				m.deleteHostLocked(ip)
			}
		}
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
	forwarding chan fakePacket
	fwdState   atomic.Pointer[forwardState]
	sc         *lifecycle.Scope
	acked      chan struct{} // closed when the device state changes
	claims     Claims
	end        Port
	receipts   [2]routeReadback // guarded by the engine state lock
	plan       Plan
	routeFloor [2]uint64
	attempted  [2]atomic.Uint64 // latest generation processed by the device, by family
	ack        sync.Mutex
	looped     atomic.Bool
	attached   bool // guarded by the engine lock
}

// Plan returns a copy of the current routing plan.
func (a *Attachment) Plan() Plan {
	a.m.mu.Lock()
	defer a.m.mu.Unlock()
	return a.m.planLocked(a)
}

// Watch calls changed at subscription and after each engine plan change.
// A shared device owner uses this watcher to apply its DevicePlan once per
// change, including when one of its attachments leaves.
func (m *Engine) Watch(ctx context.Context, changed func()) {
	for {
		m.mu.Lock()
		ch, closed := m.chg, m.closed
		m.mu.Unlock()
		changed()
		if closed {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-ch:
		}
	}
}

// Watch calls changed now and after each plan change until ctx ends.
func (a *Attachment) Watch(ctx context.Context, onChange func()) {
	for {
		a.m.mu.Lock()
		ch, gen := a.m.chg, a.m.gen
		a.m.mu.Unlock()
		onChange() // reads the plan of gen or later
		a.advance(IPv4, gen)
		a.advance(IPv6, gen)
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
	receipt  RouteReceipt
	latest   uint64
	reported bool
}

// unavailable tells a family which the device reported as down from one it
// has not reported yet or can reach without verified routes.
func (r *routeReadback) unavailable() bool {
	return r.reported && (r.receipt.Err != nil || r.receipt.Generation == 0 && !r.receipt.Ready)
}

// Ack publishes a family's latest readiness and route readback. Serialize
// observations of each family at the device. An older verified generation
// cannot overwrite a newer one, and a zero generation withdraws verification
// immediately. Reports for future generations and detached ports are ignored.
// A withdrawal requires readback of a new plan.
func (a *Attachment) Ack(f Family, receipt RouteReceipt) {
	if f != IPv4 && f != IPv6 {
		return
	}
	m := a.m
	now := m.clock.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	if !a.liveLocked() || receipt.Generation > m.gen {
		return
	}
	idx := familyIndex(f)
	state := &a.receipts[idx]
	if receipt.Generation != 0 {
		if receipt.Generation < state.latest || receipt.Generation < a.routeFloor[idx] {
			return
		}
		state.latest = receipt.Generation
	}
	if state.receipt.Generation != 0 && state.receipt.Generation >= a.routeFloor[idx] && state.receipt.Err == nil &&
		(receipt.Generation == 0 || !receipt.live(now) || !state.receipt.live(now)) {
		// Require a new readback after withdrawal, including when the same
		// device recovers and its old plan still looks identical.
		a.routeFloor[idx] = m.gen + 1
		m.changedLocked()
		if f == IPv4 && m.pool != nil {
			m.revokeFakeLocked(a)
		}
	}
	if f == IPv4 {
		a.fwdState.Store(nil)
	}
	state.receipt, state.reported = receipt, true
	if receipt.Generation != 0 {
		a.advance(f, receipt.Generation)
	} else {
		a.wake()
	}
}

func familyIndex(f Family) int {
	if f == IPv6 {
		return 1
	}
	return 0
}

func (a *Attachment) receiptLocked(f Family, now time.Time) RouteReceipt {
	r := a.receipts[familyIndex(f)].receipt
	if !a.liveLocked() || !r.live(now) {
		return RouteReceipt{}
	}
	return r
}

func (a *Attachment) readyLocked(f Family, now time.Time) bool {
	r := a.receiptLocked(f, now)
	return r.Ready || r.Generation != 0
}

// advance wakes queries of f after the installation attempt for gen. The device owns the readback result.
func (a *Attachment) advance(f Family, gen uint64) {
	attempted := &a.attempted[familyIndex(f)]
	for prev := attempted.Load(); prev < gen; prev = attempted.Load() {
		if attempted.CompareAndSwap(prev, gen) {
			break
		}
	}
	a.wake()
}

// wake lets waiting queries look at the device state again.
func (a *Attachment) wake() {
	a.ack.Lock()
	if a.acked != nil {
		close(a.acked)
		a.acked = nil
	}
	a.ack.Unlock()
}

// waitAttempt waits until the device processed gen for f or reports f as
// unavailable, or for the query deadline.
func (a *Attachment) waitAttempt(ctx context.Context, f Family, gen uint64) {
	done := func() bool {
		if a.attempted[familyIndex(f)].Load() >= gen {
			return true
		}
		a.m.mu.Lock()
		defer a.m.mu.Unlock()
		return a.receipts[familyIndex(f)].unavailable()
	}
	t := timeshim.NewTimer(a.m.clock, routeWait)
	defer t.Stop()
	for !done() {
		a.ack.Lock()
		if a.acked == nil {
			a.acked = make(chan struct{})
		}
		ch := a.acked
		a.ack.Unlock()
		if done() {
			return
		}
		select {
		case <-ch:
		case <-t.C:
			return
		case <-ctx.Done():
			return
		}
	}
}

type packetInjection struct {
	flow  *connVal
	data  []byte
	epoch uint64
}

func (a *Attachment) injectLoop(ctx context.Context) error {
	for {
		select {
		case <-ctx.Done():
			return nil
		case packet := <-a.injections:
			now := a.m.clock.Now()
			a.m.mu.Lock()
			valid := a.currentLocked(packet.epoch) && (packet.flow == nil || a.m.validFakeFlowLocked(packet.flow, now))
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

// Outbound captures DNS, drops rejected packets and translates fake
// addresses. Pass permits the caller to send the packet on this port.
// A packet redirected to another port is consumed and sent by OnForward.
// The second result is the matcher's Target. The caller must honor
// it on Pass. Redirected packets carry it to OnForward instead.
func (a *Attachment) Outbound(b []byte) (Verdict, any) {
	if !a.m.hook.Load() && !a.looped.Load() {
		return Pass, nil
	}
	f, ok := pkt.FlowOf(b)
	if !ok {
		if h, valid := pkt.ParseIP(b); valid && a.m.fake.Load() {
			a.m.mu.Lock()
			fake := a.m.pool != nil && a.m.pool.pool.Contains(h.Dst)
			a.m.mu.Unlock()
			if fake {
				return Drop, nil
			}
		}
		return Pass, nil
	}
	return a.outboundFlow(b, f)
}

func (a *Attachment) outboundFlow(b []byte, f pkt.Flow) (Verdict, any) {
	m, dst := a.m, f.Dst.Addr()
	now := m.clock.Now()
	m.mu.Lock()
	if a.looped.Load() {
		m.mu.Unlock()
		return Drop, nil
	}
	if !a.liveLocked() {
		m.mu.Unlock()
		return Drop, nil
	}
	if a.isPeerLocked(dst) {
		epoch := m.epoch
		m.mu.Unlock()
		if a.end.IsTransport == nil || a.end.IsTransport(f) {
			_ = a.ReportLoop()
		} else if a.injections != nil {
			if reply := pkt.Reject(b); reply != nil {
				a.injectPacket(reply, epoch)
			}
		}
		return Drop, nil
	}
	if handled, inject := a.outboundTCPLocked(b, f, now); handled {
		epoch := m.epoch
		m.mu.Unlock()
		if inject && a.injections != nil {
			a.injectPacket(slices.Clone(b), epoch)
		}
		return Drop, nil
	}
	return a.outboundExitLocked(b, f, now)
}

// outboundExitLocked releases the engine lock before returning.
func (a *Attachment) outboundExitLocked(b []byte, f pkt.Flow, now time.Time) (Verdict, any) {
	m := a.m
	if f.Proto == pkt.ProtoUDP && a.capturesDNSLocked(f.Dst) {
		epoch := m.epoch
		m.mu.Unlock()
		a.answerAsync(b, epoch)
		return Drop, nil
	}
	if a == m.exitLocked() && (m.pool == nil || !m.pool.pool.Contains(f.Dst.Addr())) {
		// Exit policy blocks unverified families.
		if !a.routedLocked(family(f.Dst.Addr().Is6()), now) {
			epoch := m.epoch
			m.mu.Unlock()
			a.injectUnreachable(b, epoch)
			return Drop, nil
		}
	}
	return a.outboundPolicyLocked(b, f, now)
}

func (a *Attachment) capturesDNSLocked(dst netip.AddrPort) bool {
	m := a.m
	if dst.Port() == dnsPort && a == m.exitLocked() {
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
		if u := pkt.Unreachable(b, pkt.NetworkUnreachable); u != nil {
			a.injectPacket(u, epoch)
		}
	}
}

// outboundPolicyLocked releases the engine lock before returning.
func (a *Attachment) outboundPolicyLocked(b []byte, f pkt.Flow, now time.Time) (Verdict, any) {
	m, dst := a.m, f.Dst.Addr()
	if m.set.DNS != DNSOff && len(m.set.DNSListen) == 0 && dst == m.set.DNSAddr() {
		m.mu.Unlock()
		return Drop, nil
	}
	in := MatchInput{Ingress: a.end.Name, IP: dst, Port: f.Dst.Port(), Protocol: f.Proto}
	external, epoch, matcher := m.set.Matcher != nil, m.epoch, m.rules.matcher
	fam := family(dst.Is6())
	owner := a
	var entry *fakeEntry
	var pinned *connVal
	var host hostRoute
	var association hostName
	var transport Decision
	var original connKey
	var inherited Decision
	var tail bool
	var serial uint64
	if m.pool != nil && m.pool.pool.Contains(dst) {
		var ok bool
		original, inherited, serial, tail, ok = a.originalLocked(b, f, now)
		entry = m.pool.byAddr[dst]
		pinned = m.forward[original]
		if !ok || entry == nil || entry.owner == nil || !entry.authorized() || pinned == nil && (m.pool.byName[entry.name] != entry || !entry.late && !entry.real.IsValid()) || !entry.owner.routedLocked(IPv4, now) {
			m.mu.Unlock()
			return Drop, nil
		}
		owner = entry.owner
		in.Domain, in.IP = entry.name, entry.real
		if pinned != nil && (!pinned.live() || pinned.entry != entry) {
			m.mu.Unlock()
			return Drop, nil
		}
	} else if r := m.realHostLocked(dst, now); r.owner == a {
		host = r
		association = r.names.first()
		if r.conflicts(now) || external && (association.name == "" || closed(association.decision.Done)) {
			m.mu.Unlock()
			return Drop, nil
		}
		in.Domain = association.name
	}
	if host.names != nil && host.names.transport != nil {
		transport = m.transportLocked(host, in, matcher)
	}
	floor := owner.routeFloor[familyIndex(fam)]
	m.mu.Unlock()

	decision := Decision{Action: Tunnel}
	switch {
	case pinned != nil:
		decision.Target, decision.Done = pinned.target, pinned.done
	case tail:
		decision = inherited
	case host.names != nil && host.names.transport != nil:
		decision = transport
	case entry == nil || !entry.claimed:
		decision, _ = matcher.Match(in)
	}

	if closed(decision.Done) || decision.denied() || decision.Deferred || decision.Exit != "" && decision.Exit != owner.end.Name ||
		external && decision.Action == Direct {
		return Drop, nil
	}
	if entry != nil {
		local := f.Src.Addr()
		if pinned != nil {
			local = pinned.reverse.local.Addr()
			in.IP = pinned.reverse.remote.Addr()
		} else if owner != a && owner.end.OnSource != nil {
			local = owner.end.OnSource(local)
		}
		if entry.late && pinned == nil {
			return a.latePacket(b, original, local, entry, epoch, floor, serial, decision)
		}
		if !entry.late && entry.done != decision.Done {
			return Drop, nil
		}
		return a.forwardFake(b, original, in.IP, local, entry, pinned, epoch, floor, serial, decision)
	}

	now = m.clock.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	if !a.currentLocked(epoch) || a.isPeerLocked(dst) || (host.owner == a || m.hosts[dst].owner == a) && m.hosts[dst] != host {
		return Drop, nil
	}
	if external && host.generation != 0 && (closed(association.decision.Done) || (!association.decision.Deferred || association.decision.Done != nil) && association.decision.Done != decision.Done || host.floor != floor || !now.Before(host.until) ||
		host.generation > a.receiptLocked(fam, now).Generation) {
		return Drop, nil
	}
	if (decision.Exit != "" || a == m.exitLocked() || external && decision.Action == Tunnel) &&
		(floor != a.routeFloor[familyIndex(fam)] || !a.routedLocked(fam, now)) {
		return Drop, nil
	}
	return Pass, decision.Target
}

func (a *Attachment) forwardFake(b []byte, key connKey, realIP, local netip.Addr, e *fakeEntry, pinned *connVal, epoch, floor, serial uint64, d Decision) (Verdict, any) {
	owner := e.owner // Assigned on allocation and immutable.
	if !local.Is4() || owner != a && owner.end.OnForward == nil {
		return Drop, nil
	}
	var fresh *connVal
	if pinned == nil {
		fresh = &connVal{ingress: a, entry: e, key: key, target: d.Target, done: d.Done}
		if binder, ok := d.Target.(FlowTarget); ok {
			fresh.lifetime.domain = e.name
			fresh.target = binder.BindFlow(&fresh.lifetime)
		}
	}
	m := a.m
	now := m.clock.Now()
	m.mu.Lock()
	if !a.currentLocked(epoch) || m.pool == nil || pinned == nil && m.pool.byName[e.name] != e || !e.authorized() ||
		!owner.routedLocked(IPv4, now) || owner.routeFloor[0] != floor || a.isPeerLocked(realIP) ||
		closed(d.Done) || m.forward[key] != pinned || pinned == nil && !e.late && e.real != realIP {
		m.mu.Unlock()
		return Drop, nil
	}
	id, fragmented, tail := fragment(b, a, key.local.Addr(), key.remote.Addr())
	if !m.bindFragment(b, a, key, serial, d, now) {
		m.mu.Unlock()
		return Drop, nil
	}
	v := pinned
	if v != nil && (v.done != d.Done || !v.live() || v.entry != e || v.reverse.remote.Addr() != realIP) {
		m.mu.Unlock()
		return Drop, nil
	}
	if v == nil {
		reverse := connKey{owner: owner, proto: key.proto, local: netip.AddrPortFrom(local, key.local.Port()), remote: netip.AddrPortFrom(realIP, key.remote.Port())}
		// A withdrawn mapping of the same name is still reserved for
		// late returns. A distinct live mapping can use another port.
		old := m.conns[reverse]
		withdrawn := old != nil && old.entry.name == e.name && m.forward[old.key] != old && old.key.local == key.local
		if withdrawn || !m.availablePort(&reverse) {
			m.mu.Unlock()
			return Drop, nil
		}
		v = fresh
		v.reverse = reverse
		m.conns[reverse], m.forward[key] = v, v
		e.flows++
	}
	if fragmented && !tail {
		sent, _, _ := fragment(b, owner, local, realIP)
		if !m.sentFragment(id, sent, v.reverse) {
			m.mu.Unlock()
			return Drop, nil
		}
	}
	m.pool.touch(e, now)
	v.used = now
	var state *forwardState
	if owner != a {
		state = owner.forwardStateLocked()
	}
	m.mu.Unlock()
	if !tail && !rewritePort(b, key.proto, false, key.local.Port(), v.reverse.local.Port()) || !pkt.RewriteAddr(b, true, realIP) || local != key.local.Addr() && !pkt.RewriteAddr(b, false, local) {
		return Drop, nil
	}
	if owner == a {
		return Pass, v.target
	}
	select {
	case owner.forwarding <- fakePacket{data: slices.Clone(b), flow: v, state: state}:
	default:
	}
	return Drop, nil
}

// Inbound translates replies on the attachment to which a fake flow was
// bound. A reply for another device returns through the original ingress.
func (a *Attachment) Inbound(b []byte) Verdict {
	m := a.m
	if !m.fake.Load() {
		return Pass
	}
	f, ok := pkt.FlowOf(b)
	if !ok {
		return Pass
	}
	key, quote, ok := replyKey(a, b, f)
	if !ok {
		return Pass
	}
	now := m.clock.Now()
	m.mu.Lock()
	id, fragmented, tail := fragment(b, a, f.Src.Addr(), f.Dst.Addr())
	if tail {
		if _, exists := m.fragments[id]; !exists {
			m.mu.Unlock()
			return Pass
		}
		ref, valid := m.fragmentKey(id, b, now, false)
		key, ok = ref.key, valid
		if !ok {
			m.mu.Unlock()
			return Drop
		}
	}
	v := m.conns[key]
	if v == nil {
		m.mu.Unlock()
		return Pass
	}
	ingress := v.ingress
	if !m.validFakeFlowLocked(v, now) || a.isPeerLocked(f.Src.Addr()) || fragmented && !tail && !m.remember(id, b, key, Decision{Done: v.done}, now) {
		m.mu.Unlock()
		return Drop
	}
	v.used = now
	epoch := m.epoch
	m.mu.Unlock()
	if !v.restore(b, quote, f, tail) {
		return Drop
	}
	if ingress == a {
		return Pass
	}
	if ingress.injections != nil {
		select {
		case ingress.injections <- packetInjection{data: slices.Clone(b), epoch: epoch, flow: v}:
		default:
		}
	}
	return Drop
}

// CanForward rechecks a translated outbound packet before a deferred send.
func (a *Attachment) CanForward(b []byte) bool {
	f, ok := pkt.FlowOf(b)
	if !ok {
		return false
	}
	key, ok := outboundKey(a, b, f)
	if !ok {
		return false
	}
	m := a.m
	now := m.clock.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	if id, _, tail := fragment(b, a, f.Src.Addr(), f.Dst.Addr()); tail {
		ref, valid := m.fragmentKey(id, b, now, false)
		key, ok = ref.key, valid
		if !ok {
			return false
		}
	}
	v := m.conns[key]
	return v != nil && m.validFakeFlowLocked(v, now) && !a.isPeerLocked(f.Dst.Addr())
}

func (m *Engine) validFakeFlowLocked(v *connVal, now time.Time) bool {
	e := v.entry
	return v.live() && m.pool != nil && m.pool.byAddr[e.addr] == e && (m.pool.byName[e.name] == e || v.lifetime.done.Load() != nil) && e.authorized() && m.forward[v.key] == v &&
		e.owner.routedLocked(IPv4, now) && v.ingress.liveLocked() && !e.owner.isPeerLocked(v.reverse.remote.Addr())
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
		maps.DeleteFunc(m.fragments, func(_ fragmentID, r fragmentRef) bool { return !now.Before(r.until) })
		for ip, r := range m.hosts {
			m.expireHostLocked(ip, r, now)
		}
		for k, v := range m.conns {
			if !v.live() || !v.entry.authorized() || v.lifetime.done.Load() == nil && now.Sub(v.used) >= connIdle {
				delete(m.conns, k)
				if m.forward[v.key] == v {
					m.removeForwardLocked(v)
				}
				v.entry.flows--
			}
		}
		m.mu.Unlock()
	}
}

// answerAsync answers the DNS question in b on its own goroutine (the
// resolution may take a round trip); beyond MaxInflight it is dropped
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
			now := a.m.clock.Now()
			a.m.mu.Lock()
			valid := a.responseValidLocked(epoch, response, now)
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
	decision   Decision
	owner      *Attachment
	fake       *fakeEntry
	name       string
	data       []byte
	hosts      []netip.Addr
	direct     []netip.Addr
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
	policy := dnsPolicy{matcher: m.rules.matcher, epoch: epoch, mode: m.set.DNS,
		exit: m.viaLocked() != "", external: m.set.Matcher != nil}
	m.mu.Unlock()
	return a.answerQuery(ctx, q, x, policy)
}

type cancelLookup context.CancelFunc

func (cancel cancelLookup) Close() error {
	cancel()
	return nil
}

type dnsBinding struct {
	done        <-chan struct{}
	declaration string
	id          int64
}

type dnsPolicy struct {
	matcher  Matcher
	binding  dnsBinding
	epoch    uint64
	mode     DNSMode
	exit     bool
	external bool
	claimed  bool
}

func (p dnsPolicy) match(name string, ip netip.Addr) Decision {
	if p.claimed {
		return Decision{Action: Tunnel}
	}
	if d, ok := p.matcher.Match(MatchInput{DNS: true, Domain: name, IP: ip}); ok {
		return d
	}
	return Decision{Deferred: p.external}
}

func (a *Attachment) answerQuery(ctx context.Context, q []byte, x dnsx.Query, p dnsPolicy) dnsResponse {
	m := a.m
	// Names the host claims (private names, authorized split DNS suffixes)
	// are authorization data, not rules: their answer stands whatever the
	// rule table or the active exit would choose. Unclaimed names take
	// the same rule table as every other lookup.
	if m.names != nil {
		if r, ok := m.names(q); ok {
			return dnsResponse{data: r}
		}
	}
	d := p.match(x.Name, netip.Addr{})
	if p.mode == DNSFakeIP && m.dnsOwner != nil {
		p.binding.declaration, p.binding.id, p.binding.done = m.dnsOwner(x.Name)
		p.claimed = p.binding.done != nil
	}
	f := family(x.Type == dnsx.TypeAAAA)
	now := m.clock.Now()
	m.mu.Lock()
	if !a.currentLocked(p.epoch) {
		m.mu.Unlock()
		return dnsResponse{}
	}
	owner, claimed := m.dnsOwnerLocked(x.Name, d.Exit, p.binding, p.claimed)
	p.claimed = claimed && p.mode == DNSFakeIP
	if p.claimed {
		d = Decision{Action: Tunnel}
	}
	protected := d.Action == Tunnel || d.Deferred
	if owner == nil && d.Exit == "" && !p.exit && (!protected || p.mode == DNSReal && !p.external) {
		owner = a
	}
	var version uint64
	exchanged := false
	if owner != nil {
		if owner.routedLocked(f, now) {
			version = owner.routeFloor[familyIndex(f)]
		}
		exchanged = owner.end.OnExchange != nil && x.Type != dnsx.TypeA && x.Type != dnsx.TypeAAAA
		if exchanged && version == 0 && owner.routedLocked(IPv6, now) { // either family leads to the port
			f, version = IPv6, owner.routeFloor[familyIndex(IPv6)]
		}
	}
	m.mu.Unlock()
	if !p.claimed && m.unclaimed != nil {
		if r, ok := m.unclaimed(q); ok {
			return dnsResponse{data: r}
		}
	}
	if owner == nil {
		if d.Action == Reject {
			return reply(x, dnsx.RCodeNXDomain, nil)
		}
		return reply(x, dnsx.RCodeRefused, nil)
	}
	if code := owner.dnsDecisionCode(d, version); code != 0 {
		return reply(x, code, nil)
	}
	if owner != a {
		// A query crossing ports ends when either attachment leaves.
		var cancel context.CancelFunc
		ctx, cancel = context.WithCancel(ctx)
		defer cancel()
		remove, err := owner.sc.Add(cancelLookup(cancel))
		if err != nil {
			return reply(x, dnsx.RCodeServFail, nil)
		}
		defer remove()
	}
	if d.ResolveOnPacket && (p.mode != DNSFakeIP || owner.end.OnForward == nil || x.Type != dnsx.TypeA && x.Type != dnsx.TypeAAAA) {
		return reply(x, dnsx.RCodeRefused, nil)
	}
	if x.Type != dnsx.TypeA && x.Type != dnsx.TypeAAAA {
		if exchanged && (p.exit || protected && (p.external || p.mode == DNSFakeIP)) {
			return owner.answerExchanged(ctx, q, x, p, f, version, d)
		}
		return reply(x, dnsx.RCodeOK, nil)
	}
	if protected && p.mode == DNSFakeIP {
		if x.Type != dnsx.TypeA || version == 0 || a.routeGeneration(IPv4) == 0 {
			return reply(x, dnsx.RCodeOK, nil)
		}
		return owner.answerFake(ctx, x, p, d, version)
	}
	return owner.answerResolved(ctx, x, p, d, version, p.exit || p.external && protected)
}

func (m *Engine) dnsOwnerLocked(name, explicit string, binding dnsBinding, bound bool) (*Attachment, bool) {
	// An explicit rule Exit overrides suffix selection.
	if explicit != "" {
		var owner *Attachment
		for _, a := range m.ends {
			if a.liveLocked() && a.end.Name == explicit && (owner == nil || m.beforeLocked(a, owner)) {
				owner = a
			}
		}
		return owner, false
	}
	if bound && m.dnsOwner != nil {
		for _, a := range m.ends {
			if a.liveLocked() && a.end.Declaration == binding.declaration && a.end.ID == binding.id {
				return a, true
			}
		}
		return nil, true
	}
	name = canonicalName(name)
	var owner *Attachment
	longest := 0
	for _, a := range m.ends {
		if !a.liveLocked() || m.dnsOwner != nil {
			continue
		}
		for _, suffix := range a.claims.Suffix {
			if (name == suffix || strings.HasSuffix(name, "."+suffix)) &&
				(len(suffix) > longest || len(suffix) == longest && m.beforeLocked(a, owner)) {
				owner, longest = a, len(suffix)
			}
		}
	}
	if owner != nil {
		return owner, true
	}
	if m.viaLocked() != "" {
		return m.exitLocked(), false
	}
	if m.set.Global {
		return m.cur, false
	}
	return nil, false
}

func (a *Attachment) dnsDecisionCode(d Decision, version uint64) dnsx.RCode {
	switch {
	case d.Action == Reject:
		return dnsx.RCodeNXDomain
	case d.denied() || d.Exit != "" && (d.Exit != a.end.Name || version == 0):
		return dnsx.RCodeRefused
	}
	return dnsx.RCodeOK
}

type dnsMatches struct {
	direct, routed []netip.Addr
	code           dnsx.RCode
}

// matchDNSAddresses gives the same compiled policy each resolved candidate.
// Protected answers require a device lookup with a host-supplied policy.
func (a *Attachment) matchDNSAddresses(x dnsx.Query, p dnsPolicy, first Decision, addrs []netip.Addr, version uint64, remote bool) dnsMatches {
	var result dnsMatches
	for _, ip := range addrs {
		ip = ip.Unmap()
		if !matchesAddressType(x.Type, ip) {
			continue
		}
		d := p.match(x.Name, ip)
		if code := a.dnsDecisionCode(d, version); code != 0 {
			if code == dnsx.RCodeRefused || result.code == 0 {
				result.code = code
			}
			continue
		}
		switch {
		case (d.Deferred || d.Action == Tunnel) && p.external && !remote:
			result.code = dnsx.RCodeRefused
		case d.Deferred || d.Action == Tunnel:
			result.routed = append(result.routed, ip)
		case first.Exit == "":
			result.direct = append(result.direct, ip)
		default:
			result.code = dnsx.RCodeRefused
		}
	}
	return result
}

func (a *Attachment) answerResolved(ctx context.Context, x dnsx.Query, p dnsPolicy, first Decision, version uint64, remote bool) dnsResponse {
	var addrs []netip.Addr
	var code dnsx.RCode
	ttl := realTTL
	if remote {
		if version == 0 {
			return reply(x, dnsx.RCodeOK, nil)
		}
		addrs, ttl, code = a.resolveExit(ctx, x.Name, first)
	} else {
		addrs, code = a.local(ctx, x.Name)
	}
	if code != 0 {
		return reply(x, code, nil)
	}
	matches := a.matchDNSAddresses(x, p, first, addrs, version, remote)
	if remote && a.routeGeneration(family(x.Type == dnsx.TypeAAAA)) != version {
		return reply(x, dnsx.RCodeOK, nil)
	}
	if len(matches.direct)+len(matches.routed) == 0 {
		return reply(x, matches.code, nil)
	}
	if remote && !p.external { // the existing exit plan already covers these names
		r := routeReply(x, addressRecords(x, append(matches.direct, matches.routed...), ttl), version)
		r.owner = a
		return r
	}
	if !remote {
		version = 0
	}
	if p.mode == DNSReal && len(matches.direct) > 0 {
		matches.direct = a.m.directHosts(matches.direct, p.epoch, x.Name)
	}
	hosts, gen := a.routeHosts(ctx, matches.routed, p.epoch, x.Name, version, first)
	records := addressRecords(x, append(matches.direct, hosts...), ttl)
	r := routeReply(x, records, max(gen, version))
	r.hosts, r.name, r.owner, r.decision = hosts, x.Name, a, first
	if p.mode == DNSReal {
		r.direct = matches.direct
	}
	return r
}

// answerFake answers a tunnel name with its fake address once the exit
// side resolved it (an IPv4 address: the pool is IPv4; other types get
// an empty answer).
func (a *Attachment) answerFake(ctx context.Context, x dnsx.Query, policy dnsPolicy, first Decision, version uint64) dnsResponse {
	m := a.m
	now := m.clock.Now()
	m.mu.Lock()
	owner, _ := m.dnsOwnerLocked(x.Name, first.Exit, policy.binding, policy.claimed)
	if m.pool == nil || owner != a || !a.currentLocked(policy.epoch) || !a.routedLocked(IPv4, now) {
		m.mu.Unlock()
		return reply(x, dnsx.RCodeServFail, nil)
	}
	p := m.pool
	if old := p.byName[x.Name]; old != nil && (old.owner != a || old.binding != policy.binding.done || old.claimed != policy.claimed || old.done != first.Done || old.late != first.ResolveOnPacket || !old.authorized()) {
		m.pool.retire(old)
	}
	e := p.lookup(x.Name, now)
	if e == nil {
		want := p.want
		m.mu.Unlock()
		a.saveFakeAsync(p, want)
		m.log.Warn("splitroute: fake-IP allocation unavailable", "pool", p.pool)
		return reply(x, dnsx.RCodeServFail, nil)
	}
	if e.owner == nil {
		e.owner, e.binding, e.claimed = a, policy.binding.done, policy.claimed
		e.done, e.late = first.Done, first.ResolveOnPacket
	}
	fake := e.addr
	if e.late {
		want := p.want
		m.mu.Unlock()
		a.saveFakeAsync(p, want)
		r := routeReply(x, addressRecords(x, []netip.Addr{fake}, FakeTTL), version)
		r.fake, r.owner = e, a
		return r
	}
	result := a.resolveFakeLocked(ctx, p, e, x, policy, first, version, now)
	if result.canceled {
		return dnsResponse{}
	}
	if a.routeGeneration(IPv4) != version {
		return reply(x, dnsx.RCodeOK, nil)
	}
	if !result.resolved {
		if len(result.direct) != 0 {
			r := routeReply(x, addressRecords(x, result.direct, result.ttl), version)
			r.owner = a
			return r
		}
		return reply(x, result.code, nil)
	}
	r := routeReply(x, addressRecords(x, []netip.Addr{fake}, min(FakeTTL, result.ttl)), version)
	r.fake, r.owner = e, a
	return r
}

type fakeResolution struct {
	direct   []netip.Addr
	ttl      time.Duration
	code     dnsx.RCode
	resolved bool
	canceled bool
}

type fakePending struct {
	done   chan struct{}
	result fakeResolution
}

// resolveFakeLocked releases the engine lock and resolves stale mappings.
func (a *Attachment) resolveFakeLocked(ctx context.Context, p *fakePool, e *fakeEntry, x dnsx.Query, policy dnsPolicy, first Decision, version uint64, now time.Time) fakeResolution {
	m := a.m
	fresh := a.freshFakeLocked(e, now)
	left := e.expires.Sub(now)
	if !e.authorized() {
		m.mu.Unlock()
		return fakeResolution{code: dnsx.RCodeServFail}
	}
	if !fresh && e.resolving != nil {
		pending := e.resolving
		m.mu.Unlock()
		select {
		case <-pending.done:
			return pending.result
		case <-ctx.Done():
			return fakeResolution{canceled: true}
		}
	}
	var pending *fakePending
	if !fresh {
		pending = &fakePending{done: make(chan struct{})}
		e.resolving = pending
	}
	want := p.want
	m.mu.Unlock()
	a.saveFakeAsync(p, want)
	if fresh {
		return fakeResolution{resolved: true, ttl: left}
	}
	addrs, ttl, code := a.resolveExit(ctx, x.Name, first)
	var matches dnsMatches
	if code == 0 {
		matches = a.matchDNSAddresses(x, policy, first, addrs, version, true)
		code = matches.code
	}
	now = m.clock.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	defer close(pending.done)
	if e.resolving == pending {
		e.resolving = nil
	}
	if !a.currentLocked(policy.epoch) || m.pool != p || p.byName[e.name] != e || !e.authorized() ||
		a.routeFloor[familyIndex(IPv4)] != version || !a.routedLocked(IPv4, now) {
		pending.result = fakeResolution{code: dnsx.RCodeServFail}
		return pending.result
	}
	for _, ip := range matches.routed {
		if !a.isPeerLocked(ip) {
			e.real, e.expires = ip, now.Add(ttl)
			pending.result = fakeResolution{resolved: true, ttl: ttl}
			return pending.result
		}
		code = dnsx.RCodeServFail
	}
	if policy.external && len(addrs) != 0 {
		e.real, e.expires = netip.Addr{}, time.Time{}
	}
	pending.result = fakeResolution{code: code, direct: matches.direct, ttl: ttl}
	return pending.result
}

func (a *Attachment) freshFakeLocked(e *fakeEntry, now time.Time) bool {
	return e.real.IsValid() && !a.isPeerLocked(e.real) && now.Before(e.expires)
}

// resolveExit resolves through the selected port and keeps the upstream TTL.
func (a *Attachment) resolveExit(ctx context.Context, name string, d Decision) ([]netip.Addr, time.Duration, dnsx.RCode) {
	ctx, cancel := timeshim.WithTimeout(ctx, a.m.clock, resolveTimeout)
	defer cancel()
	if a.end.OnResolve == nil || closed(d.Done) {
		return nil, 0, dnsx.RCodeServFail
	}
	addrs, ttl, err := a.end.OnResolve(ctx, name, d.Target)
	if closed(d.Done) {
		return nil, 0, dnsx.RCodeServFail
	}
	if err = errors.Join(err, ctx.Err()); err != nil {
		a.m.log.Debug("splitroute: exit-side resolution failed", "name", name, "err", err)
		if errors.Is(err, ErrRefused) {
			return nil, 0, dnsx.RCodeRefused
		}
		return nil, 0, failureCode(err)
	}
	return addrs, clampTTL(ttl), 0
}

// failureCode is the answer to a client for a failed resolution.
func failureCode(err error) dnsx.RCode {
	if de, ok := errors.AsType[*net.DNSError](err); ok && de.IsNotFound {
		return dnsx.RCodeNXDomain
	}
	return dnsx.RCodeServFail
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
		if ctx.Err() != nil && parent.Err() == nil {
			a.m.log.Warn("splitroute: the host's resolver did not answer; it must not point at the engine DNS address", "name", name)
		}
		return nil, failureCode(err)
	}
	addrs = slices.Clone(addrs)
	for i := range addrs {
		addrs[i] = addrs[i].Unmap()
	}
	return addrs, 0
}

// routeHosts holds host routes into the device for addrs (real mode
// tunnel names) and waits until they are installed.
func (a *Attachment) routeHosts(ctx context.Context, addrs []netip.Addr, epoch uint64, name string, version uint64, d Decision) ([]netip.Addr, uint64) {
	m := a.m
	now := m.clock.Now()
	m.mu.Lock()
	if !a.currentLocked(epoch) || len(addrs) == 0 {
		m.mu.Unlock()
		return nil, 0
	}
	f := family(addrs[0].Is6())
	if version != 0 && (version != a.routeFloor[familyIndex(f)] || !a.routedLocked(f, now)) {
		m.mu.Unlock()
		return nil, 0
	}
	needed := a.addHostRoutesLocked(addrs, f, name, now, d, epoch)
	pending := a.receiptLocked(f, now).Generation < needed
	m.mu.Unlock()
	if pending {
		a.waitAttempt(ctx, f, needed)
	}
	now = m.clock.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	if !a.currentLocked(epoch) || !a.routedLocked(f, now) || version != 0 && version != a.routeFloor[familyIndex(f)] {
		return nil, 0
	}
	verified := a.receiptLocked(f, now).Generation
	needed = a.routeFloor[familyIndex(f)]
	return slices.DeleteFunc(addrs, func(ip netip.Addr) bool {
		r, present := m.hosts[ip]
		if !present || closed(d.Done) || r.owner != a || r.generation > verified || !now.Before(r.until) ||
			!r.permits(name, d, now) || r.floor != a.routeFloor[familyIndex(f)] {
			return true
		}
		needed = max(needed, r.generation)
		return false
	}), needed
}

func (a *Attachment) addHostRoutesLocked(addrs []netip.Addr, f Family, name string, now time.Time, d Decision, epoch uint64) uint64 {
	m := a.m
	floor := a.routeFloor[familyIndex(f)]
	needed := floor
	added := false
	for _, ip := range addrs {
		if a.isPeerLocked(ip) || m.set.Matcher != nil && slices.ContainsFunc(m.base.Exclude, func(p netip.Prefix) bool { return p.Contains(ip) }) {
			continue
		}
		r := m.realHostLocked(ip, now)
		if !a.currentLocked(epoch) {
			return 0
		}
		if r.owner == a && r.floor != floor {
			m.hostCount -= r.count()
			r.names = nil
		}
		if !m.recordHost(&r, name, d, now) {
			continue
		}
		if r.owner != nil && r.owner != a {
			m.hosts[ip] = r
			continue
		}
		if r.owner != a {
			r.generation, r.owner = m.gen+1, a
			added = true
		}
		r.floor, r.epoch = floor, epoch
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
	return a.liveLocked() && a.routeFloor[familyIndex(f)] != 0 && a.receiptLocked(f, now).Generation >= a.routeFloor[familyIndex(f)]
}

func (a *Attachment) routeGeneration(f Family) uint64 {
	now := a.m.clock.Now()
	a.m.mu.Lock()
	defer a.m.mu.Unlock()
	if a.routedLocked(f, now) {
		return a.routeFloor[familyIndex(f)]
	}
	return 0
}

// clampTTL bounds an upstream ttl to [minTTL, maxTTL].
func clampTTL(d time.Duration) time.Duration { return min(max(d, minTTL), maxTTL) }

func (a *Attachment) responseValidLocked(epoch uint64, response dnsResponse, now time.Time) bool {
	if !a.currentLocked(epoch) {
		return false
	}
	if closed(response.decision.Done) {
		return false
	}
	for _, ip := range response.direct {
		h := a.m.hosts[ip]
		if h.names != nil && a.m.hostCount < a.m.maxHosts && !h.permits(response.name, Decision{Action: Direct}, now) {
			return false
		}
	}
	if response.generation == 0 {
		return true
	}
	owner := a
	if response.owner != nil {
		owner = response.owner
	}
	r := owner.receiptLocked(response.family, now)
	m := owner.m
	floor := owner.routeFloor[familyIndex(response.family)]
	if response.generation < floor || r.Generation < response.generation {
		return false
	}
	if e := response.fake; e != nil && (m.pool == nil || m.pool.byAddr[e.addr] != e || e.owner != owner || !e.authorized() || !e.late && (!e.real.IsValid() || owner.isPeerLocked(e.real))) {
		return false
	}
	for _, ip := range response.hosts {
		h, ok := m.hosts[ip]
		if !ok || h.owner != owner || h.generation > r.Generation || !now.Before(h.until) || !h.permits(response.name, response.decision, now) || h.floor != floor {
			return false
		}
	}
	return true
}

func (a *Attachment) currentLocked(epoch uint64) bool {
	return a.m.epoch == epoch && a.liveLocked()
}

func (a *Attachment) liveLocked() bool {
	return a.m.started && a.attached && a.active()
}

func (a *Attachment) active() bool {
	return a.sc.Context().Err() == nil && !a.looped.Load()
}

func (a *Attachment) isPeerLocked(addr netip.Addr) bool {
	_, ok := a.m.peerIPs[addr.Unmap()]
	return ok
}

func canonicalName(name string) string {
	return strings.ToLower(strings.TrimSuffix(name, "."))
}
