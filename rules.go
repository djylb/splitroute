package splitroute

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/djylb/geomatch"
)

// Action is what a rule does with the traffic it matches.
type Action uint8

// Actions.
const (
	// Direct leaves traffic on the system's routes.
	Direct Action = iota
	// Tunnel sends matching traffic to the selected device.
	Tunnel
	// Reject drops it (a name: NXDOMAIN).
	Reject
)

func (a Action) String() string {
	switch a {
	case Tunnel:
		return "tunnel"
	case Reject:
		return "reject"
	case Direct:
		return "direct"
	}
	return "Action(" + strconv.Itoa(int(a)) + ")"
}

// MatchInput describes the destination being classified. DNS is true for a
// name lookup, where Port and Protocol are both zero. IP is invalid until
// resolution supplies a candidate. A packet has its IP protocol number and,
// when available, its destination port and original domain. Fake-IP packets
// use the mapped destination IP. Routed real DNS addresses carry any
// unambiguous DNS name associated with the route.
type MatchInput struct {
	// Ingress is the receiving port for outbound packets. A matcher can
	// return a per-port classifier as Target for a stateful caller.
	Ingress  string
	IP       netip.Addr
	Domain   string
	Port     uint16
	Protocol uint8
	DNS      bool
}

// Decision uses Action to classify the destination. Exit optionally binds
// Tunnel to a named Port with verified routes. It overrides the suffix and
// prefix claims of other ports for DNS binding and, through ExitPrefixer,
// for packet dispatch. An absent named port refuses.
// Deferred means more attributes are needed. Return it as a matched decision
// when missing DNS attributes could change the outcome. DNS then uses the
// device resolver and retains capture for a subsequent packet decision.
// Exit can also bind a Deferred decision. Deferred packets are dropped.
type Decision struct {
	// Target is an optional immutable reference for the packet sender.
	// It is opaque to the engine. Outbound and OnForward preserve it across
	// address translation. Use a pointer for allocation-free forwarding.
	Target any
	// Done closes when this target authorization ends. A distinct channel
	// identifies each authorization, including a reissued one.
	Done <-chan struct{}
	Exit string
	// ResolveOnPacket defers a protected lookup until transport attributes
	// select a target. It requires fake addressing and OnForward.
	ResolveOnPacket bool
	Action          Action
	Deferred        bool
}

func (d Decision) denied() bool {
	return d.Action >= Reject || d.Exit != "" && d.Action != Tunnel && !d.Deferred
}

// Matcher is an immutable, concurrent-safe compiled policy with no I/O.
// The engine calls both methods outside its locks.
// With a host-supplied matcher, an unmatched DNS input is deferred. Direct
// DNS resolution requires an explicit Direct decision that is safe with the
// available attributes. An intercepted packet requires a Tunnel decision
// to pass through the device. Prefixes returns unconditional destination
// prefixes for Plan routes and exclusions. Include conditional traffic in
// Settings.Include or Global when it needs capture beyond DNS-created routes.
type Matcher interface {
	Match(in MatchInput) (Decision, bool)
	Prefixes(action Action) []netip.Prefix
}

// ExitPrefixer is an optional Matcher extension. ExitPrefixes returns the
// unconditional Tunnel prefixes whose Decision names a port as Exit, by
// port name. Those ports dispatch them ahead of claims (Plan.Bound);
// Prefixes(Tunnel) should not list them again.
type ExitPrefixer interface {
	ExitPrefixes() map[string][]netip.Prefix
}

// Match applies the built-in name rules to DNS and the IP rules to packets.
// It filters rejected IPs from DNS answers. A packet associated with a DNS
// name can also match the name rules.
func (rs *Rules) Match(in MatchInput) (Decision, bool) {
	if in.IP.IsValid() {
		if action, ok := rs.IP(in.IP); ok && (!in.DNS || action == Reject) {
			return Decision{Action: action}, true
		}
	}
	if in.Domain != "" {
		action, ok := rs.Name(in.Domain)
		return Decision{Action: action}, ok
	}
	return Decision{}, false
}

func parseAction(s string) (Action, error) {
	switch s {
	case "tunnel":
		return Tunnel, nil
	case "direct":
		return Direct, nil
	case "reject":
		return Reject, nil
	}
	return 0, fmt.Errorf("action %q: %w", s, errAction)
}

// Rule kinds.
const (
	kDomain  = "DOMAIN"
	kSuffix  = "DOMAIN-SUFFIX"
	kKeyword = "DOMAIN-KEYWORD"
	kGeosite = "GEOSITE"
	kCIDR    = "IP-CIDR"
	kGeoIP   = "GEOIP"
	kASN     = "IP-ASN"
	kMatch   = "MATCH"
)

// Rule is one parsed rule: TYPE,VALUE,ACTION (MATCH,ACTION).
type Rule struct {
	prefix netip.Prefix // IP-CIDR
	Kind   string
	Value  string
	Action Action
}

// ParseRule parses one rule and reports unsupported kinds as invalid.
func ParseRule(s string) (Rule, error) {
	r, err := parseRule(s)
	if err != nil {
		return Rule{}, &FieldError{Field: "Rule", Err: err}
	}
	return r, nil
}

func parseRule(s string) (Rule, error) {
	f := strings.Split(s, ",")
	for i := range f {
		f[i] = strings.TrimSpace(f[i])
	}
	if len(f) == 2 && f[0] == kMatch {
		a, err := parseAction(f[1])
		return Rule{Kind: kMatch, Action: a}, err
	}
	if len(f) != 3 || f[1] == "" {
		return Rule{}, errRuleSyntax
	}
	a, err := parseAction(f[2])
	if err != nil {
		return Rule{}, err
	}
	return normalizeRule(Rule{Kind: f[0], Value: f[1], Action: a})
}

func normalizeRule(r Rule) (Rule, error) {
	value := r.Value
	switch r.Kind {
	case kDomain, kSuffix, kKeyword:
		r.Value = strings.ToLower(strings.TrimSuffix(r.Value, "."))
		if _, err := geomatch.Compile([]string{r.geo()}); err != nil {
			return Rule{}, fmt.Errorf("%s value %q: %w", r.Kind, value, errRuleDomain)
		}
	case kGeosite, kGeoIP:
		r.Value = strings.ToLower(r.Value)
	case kASN:
		asn, neg, err := parseASNValue(r.Value)
		if err != nil {
			return Rule{}, err
		}
		r.Value = strconv.FormatUint(uint64(asn), 10)
		if neg {
			r.Value = "!" + r.Value
		}
	case kCIDR:
		p, err := netip.ParsePrefix(r.Value)
		if err != nil || p.Addr().Is4In6() {
			return Rule{}, fmt.Errorf("IP-CIDR value %q: %w", r.Value, errRuleCIDR)
		}
		r.prefix = p.Masked()
	default:
		return Rule{}, fmt.Errorf("rule type %q: %w", r.Kind, errRuleKind)
	}
	return r, nil
}

// parseASNValue parses the value of an IP-ASN rule: an AS number with or
// without an AS prefix, which ! negates.
func parseASNValue(v string) (uint32, bool, error) {
	s, negate := strings.CutPrefix(strings.TrimSpace(v), "!")
	s = strings.TrimSpace(s)
	if len(s) > 2 && strings.EqualFold(s[:2], "AS") {
		s = s[2:]
	}
	n, perr := strconv.ParseUint(s, 10, 32)
	if perr != nil || n == 0 {
		return 0, false, fmt.Errorf("IP-ASN value %q: %w", v, errRuleASN)
	}
	return uint32(n), negate, nil
}

// named reports a rule decided by a name (needs dns).
func (r Rule) named() bool {
	return r.Kind == kDomain || r.Kind == kSuffix || r.Kind == kKeyword || r.Kind == kGeosite
}

func (r Rule) isPrivateGeoIP() bool {
	return r.Kind == kGeoIP && r.Value == "private"
}

// geo is the geomatch text of a name rule.
func (r Rule) geo() string {
	switch r.Kind {
	case kDomain:
		return "full:" + r.Value
	case kSuffix:
		return "domain:" + r.Value
	case kKeyword:
		return "keyword:" + r.Value
	case kGeosite:
		return "geosite:" + r.Value
	}
	return ""
}

var errNegatedASN = errors.New("negated IP-ASN is not a set of routes")

// DefaultGeoIPRoutes is the default limit on routes expanded from GEOIP rules.
const DefaultGeoIPRoutes = 20000

// Rules is a compiled rule list. Name rules decide DNS questions, first
// hit from the top, with GEOSITE entries expanded from geodata; IP rules become routes: an IP-CIDR range, or the ranges
// a GEOIP rule expands to from the geodata, goes into the device (tunnel,
// reject) or stays on the host's routes (direct), unless an earlier IP
// rule's range already covers it (first hit = the kernel's longest
// prefix with shadowed ranges left out). An IP-ASN rule expands like GEOIP
// from the ASN file (negated entries are skipped). The GEOIP and IP-ASN
// ranges count against a cap; those past it are left out (GeoIPDropped). MATCH is the action of
// names no rule hits. Rules whose geodata is missing are skipped and
// reported by Status.
type Rules struct {
	names                     []nameRule
	ip                        map[netip.Prefix]Action
	bits4, bits6              []int
	tunnel                    []netip.Prefix
	direct                    []netip.Prefix
	reject                    []netip.Prefix
	skipped                   []string
	geoIPRoutes, geoIPDropped int
	named                     bool
	geoIP, geoSite, asn       bool // GEOIP (but PRIVATE), GEOSITE or IP-ASN rules are present
}

// RulesConfig configures rule compilation against a geodata snapshot.
type RulesConfig struct {
	Geo   *geomatch.GeoData
	Rules []string
	// PrivatePrefixes overrides built-in GEOIP,PRIVATE when Geo is nil.
	PrivatePrefixes []netip.Prefix
	GeoIPRoutesMax  int
}

type nameRule struct {
	matcher *geomatch.Matcher
	action  Action
}

// Compile compiles a first-match rule list.
func Compile(c RulesConfig) (*Rules, error) {
	return compileRules(c, nil)
}

func compileRules(c RulesConfig, skipped map[string]bool) (*Rules, error) {
	rules, geo := c.Rules, c.Geo
	fallback := geo == nil
	if fallback {
		geo = geomatch.NewGeoData(geomatch.GeoFiles{})
	}
	geoMax := geoRouteLimit(c.GeoIPRoutesMax)
	rs := &Rules{ip: make(map[netip.Prefix]Action)}
	parsed, invalid := parseRules(rules, false)
	if len(invalid) != 0 {
		return nil, invalid
	}
	if err := rs.addRules(parsed, c, geo, fallback && c.PrivatePrefixes != nil, geoMax, skipped); err != nil {
		return nil, err
	}
	slices.Sort(rs.bits4)
	slices.Sort(rs.bits6)
	return rs, nil
}

func geoRouteLimit(limit int) int {
	if limit == 0 {
		return DefaultGeoIPRoutes
	}
	return limit
}

func (rs *Rules) addRules(parsed []Rule, c RulesConfig, geo *geomatch.GeoData, privateOverride bool, geoMax int, skipped map[string]bool) error {
	missingNames := make(map[string]bool)
	for i, r := range parsed {
		s := c.Rules[i]
		switch {
		case r.Kind == kMatch:
			rs.names = append(rs.names, nameRule{action: r.Action})
		case r.Kind == kCIDR:
			rs.addIP(r.prefix, r.Action)
		case privateOverride && r.isPrivateGeoIP():
			if err := rs.addPrivate(c.PrivatePrefixes, r.Action); err != nil {
				return &FieldError{Field: "PrivatePrefixes", Err: err}
			}
		default:
			strict := skipped != nil && !skipped[s]
			if err := rs.addGeoRule(geo, r, s, geoMax, strict, missingNames); err != nil {
				return &FieldError{Field: fmt.Sprintf("Rules[%d]", i), Err: err}
			}
		}
	}
	return nil
}

func (rs *Rules) addIP(p netip.Prefix, a Action) bool {
	for b := 0; b <= p.Bits(); b++ {
		if _, ok := rs.ip[netip.PrefixFrom(p.Addr(), b).Masked()]; ok {
			return false // shadowed by an earlier rule
		}
	}
	rs.ip[p] = a
	bits := &rs.bits4
	if p.Addr().Is6() {
		bits = &rs.bits6
	}
	if !slices.Contains(*bits, p.Bits()) {
		*bits = append(*bits, p.Bits())
	}
	switch a {
	case Tunnel:
		rs.tunnel = append(rs.tunnel, p)
	case Direct:
		rs.direct = append(rs.direct, p)
	case Reject:
		rs.reject = append(rs.reject, p)
	}
	return true
}

func (rs *Rules) addPrivate(prefixes []netip.Prefix, action Action) error {
	for _, p := range prefixes {
		if !p.IsValid() || p.Addr().Is4In6() {
			return errInvalidPrefix
		}
		rs.addIP(p.Masked(), action)
	}
	return nil
}

func (rs *Rules) addGeoRule(geo *geomatch.GeoData, r Rule, original string, limit int, strict bool, missingNames map[string]bool) error {
	var prefixes []netip.Prefix
	var err error
	switch r.Kind {
	case kGeoIP:
		rs.geoIP = rs.geoIP || r.Value != "private"
		g, loadErr := geo.LoadIP("", r.Value)
		if loadErr == nil && g.Inverse {
			rs.skipped = append(rs.skipped, original) // an inverse entry is not a set of routes
			return nil
		}
		if loadErr == nil {
			prefixes = g.Prefixes
		}
		err = loadErr
	case kASN:
		rs.asn = true
		prefixes, err = asnPrefixes(geo, r.Value)
	default:
		return rs.addNameRule(geo, r, original, strict, missingNames)
	}
	if err != nil {
		if strict {
			return err
		}
		rs.skipped = append(rs.skipped, original)
		return nil
	}
	rs.addGeoPrefixes(prefixes, r.Action, limit)
	return nil
}

func (rs *Rules) addGeoPrefixes(prefixes []netip.Prefix, action Action, limit int) {
	for _, p := range prefixes {
		if limit > 0 && rs.geoIPRoutes >= limit {
			rs.geoIPDropped++
			continue
		}
		if rs.addIP(p.Masked(), action) {
			rs.geoIPRoutes++
		}
	}
}

func asnPrefixes(geo *geomatch.GeoData, value string) ([]netip.Prefix, error) {
	n, neg, _ := parseASNValue(value)
	if neg {
		return nil, errNegatedASN
	}
	table, err := geo.ASN()
	if err != nil {
		return nil, fmt.Errorf("%w", err)
	}
	prefixes := table.Prefixes(n)
	if len(prefixes) == 0 {
		return nil, fmt.Errorf("AS%d: %w", n, errASNAddresses)
	}
	return prefixes, nil
}

func (rs *Rules) addNameRule(geo *geomatch.GeoData, r Rule, original string, strict bool, missing map[string]bool) error {
	rs.geoSite = rs.geoSite || r.Kind == kGeosite
	text := r.geo()
	if missing[text] {
		// A duplicate contributes no matches. Keep the first diagnostic.
		rs.named = true
		return nil
	}
	matcher, err := (geomatch.Compiler{GeoData: geo}).Compile([]string{text})
	if err != nil {
		if !errors.Is(err, geomatch.ErrGeoData) || strict {
			return fmt.Errorf("%w", err)
		}
		missing[text] = true
		rs.skipped = append(rs.skipped, original)
		return nil
	}
	rs.named = true
	rs.names = append(rs.names, nameRule{matcher: matcher, action: r.Action})
	return nil
}

func parseRules(texts []string, dnsOff bool) ([]Rule, Errors) {
	parsed := make([]Rule, 0, len(texts))
	var invalid Errors
	for i, text := range texts {
		r, err := parseRule(text)
		if err == nil {
			switch {
			case r.Kind == kMatch && i != len(texts)-1:
				err = errMatchPosition
			case dnsOff && r.named():
				err = errNamedDNS
			}
		}
		if err != nil {
			invalid = append(invalid, &FieldError{Field: fmt.Sprintf("Rules[%d]", i), Err: err})
		}
		parsed = append(parsed, r)
	}
	return parsed, invalid
}

// Prefixes returns a copy of the compiled prefixes for action.
func (rs *Rules) Prefixes(action Action) []netip.Prefix {
	switch action {
	case Tunnel:
		return slices.Clone(rs.tunnel)
	case Direct:
		return slices.Clone(rs.direct)
	case Reject:
		return slices.Clone(rs.reject)
	}
	return nil
}

// Status reports the geodata used by the rules and returns a copy of diagnostics.
func (rs *Rules) Status() RuleStatus {
	return RuleStatus{
		Skipped: slices.Clone(rs.skipped), GeoIPRoutes: rs.geoIPRoutes, GeoIPDropped: rs.geoIPDropped,
		NeedsGeoIP: rs.geoIP, NeedsGeoSite: rs.geoSite, NeedsASN: rs.asn,
	}
}

// Named reports name rules in effect (they need dns).
func (rs *Rules) Named() bool { return rs.named }

// Name is the action of a DNS name: the first name rule that hits, else
// MATCH; ok false when neither decides (direct).
func (rs *Rules) Name(name string) (Action, bool) {
	for _, r := range rs.names {
		if r.matcher == nil || r.matcher.MatchDomain(name) {
			return r.action, true
		}
	}
	return Direct, false
}

// IP returns the first IP rule that matches addr.
func (rs *Rules) IP(addr netip.Addr) (Action, bool) {
	addr = addr.Unmap().WithZone("")
	widths := rs.bits4
	if addr.Is6() {
		widths = rs.bits6
	}
	for _, bits := range slices.Backward(widths) {
		a, ok := rs.ip[netip.PrefixFrom(addr, bits).Masked()]
		if ok {
			return a, true
		}
	}
	return Direct, false
}
