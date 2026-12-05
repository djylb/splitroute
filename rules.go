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

func parseAction(s string) (Action, error) {
	switch s {
	case "tunnel":
		return Tunnel, nil
	case "direct":
		return Direct, nil
	case "reject":
		return Reject, nil
	}
	return 0, fmt.Errorf("action %q: want tunnel, direct or reject", s)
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
		return Rule{}, errors.New("want TYPE,VALUE,ACTION or MATCH,ACTION")
	}
	a, err := parseAction(f[2])
	if err != nil {
		return Rule{}, err
	}
	r := Rule{Kind: f[0], Value: f[1], Action: a}
	switch r.Kind {
	case kDomain, kSuffix, kKeyword:
		r.Value = strings.ToLower(strings.TrimSuffix(r.Value, "."))
		if _, err := geomatch.Compile([]string{r.geo()}); err != nil {
			return Rule{}, fmt.Errorf("%s value %q: not a domain", r.Kind, f[1])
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
		if err != nil {
			return Rule{}, fmt.Errorf("IP-CIDR value %q: not a CIDR", r.Value)
		}
		r.prefix = p.Masked()
	default:
		return Rule{}, fmt.Errorf("rule type %q: not supported (DOMAIN, DOMAIN-SUFFIX, DOMAIN-KEYWORD, GEOSITE, IP-CIDR, GEOIP, IP-ASN, MATCH)", r.Kind)
	}
	return r, nil
}

// parseASNValue parses the value of an IP-ASN rule: an AS number with or
// without an AS prefix, which ! negates.
func parseASNValue(v string) (asn uint32, negate bool, err error) {
	s, negate := strings.CutPrefix(strings.TrimSpace(v), "!")
	s = strings.TrimSpace(s)
	if len(s) > 2 && strings.EqualFold(s[:2], "AS") {
		s = s[2:]
	}
	n, perr := strconv.ParseUint(s, 10, 32)
	if perr != nil || n == 0 {
		return 0, false, fmt.Errorf("IP-ASN value %q: not an AS number", v)
	}
	return uint32(n), negate, nil
}

// named reports a rule decided by a name (needs dns).
func (r Rule) named() bool {
	return r.Kind == kDomain || r.Kind == kSuffix || r.Kind == kKeyword || r.Kind == kGeosite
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
	rules, geo, geoMax := c.Rules, c.Geo, c.GeoIPRoutesMax
	fallback := geo == nil
	if fallback {
		geo = geomatch.NewGeoData(geomatch.GeoFiles{})
	}
	if geoMax == 0 {
		geoMax = DefaultGeoIPRoutes
	}
	rs := &Rules{ip: make(map[netip.Prefix]Action)}
	addIP := func(p netip.Prefix, a Action) bool {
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
	parsed, invalid := parseRules(rules, false)
	if len(invalid) != 0 {
		return nil, invalid
	}
	missingNames := make(map[string]bool)
	for i, r := range parsed {
		s := rules[i]
		switch {
		case r.Kind == kMatch:
			rs.names = append(rs.names, nameRule{action: r.Action})
		case r.Kind == kCIDR:
			addIP(r.prefix, r.Action)
		case r.Kind == kGeoIP && r.Value == "private" && fallback && c.PrivatePrefixes != nil:
			for _, p := range c.PrivatePrefixes {
				if !p.IsValid() || p.Addr().Is4In6() {
					return nil, &FieldError{Field: "PrivatePrefixes", Err: errors.New("invalid IP prefix")}
				}
				addIP(p.Masked(), r.Action)
			}
		case r.Kind == kGeoIP:
			rs.geoIP = rs.geoIP || r.Value != "private"
			g, err := geo.LoadIP("", r.Value)
			if err != nil && skipped != nil && !skipped[s] {
				return nil, &FieldError{Field: fmt.Sprintf("Rules[%d]", i), Err: err}
			}
			if err != nil || g.Inverse {
				rs.skipped = append(rs.skipped, s) // no geodata, or an inverse entry (not a set of routes)
				continue
			}
			for _, p := range g.Prefixes {
				if geoMax > 0 && rs.geoIPRoutes >= geoMax {
					rs.geoIPDropped++
					continue
				}
				if addIP(p.Masked(), r.Action) {
					rs.geoIPRoutes++
				}
			}
		case r.Kind == kASN:
			rs.asn = true
			var prefixes []netip.Prefix
			err := errNegatedASN
			if n, neg, _ := parseASNValue(r.Value); !neg {
				var tab *geomatch.ASNTable
				if tab, err = geo.ASN(); err == nil {
					if prefixes = tab.Prefixes(n); len(prefixes) == 0 {
						err = fmt.Errorf("AS%d: no addresses", n)
					}
				}
			}
			if err != nil && skipped != nil && !skipped[s] {
				return nil, &FieldError{Field: fmt.Sprintf("Rules[%d]", i), Err: err}
			}
			if err != nil {
				rs.skipped = append(rs.skipped, s) // no ASN file, no addresses, or a negated entry (not a set of routes)
				continue
			}
			for _, p := range prefixes {
				if geoMax > 0 && rs.geoIPRoutes >= geoMax {
					rs.geoIPDropped++
					continue
				}
				if addIP(p.Masked(), r.Action) {
					rs.geoIPRoutes++
				}
			}
		default:
			rs.geoSite = rs.geoSite || r.Kind == kGeosite
			text := r.geo()
			if missingNames[text] {
				// A duplicate contributes no matches. Keep the first diagnostic.
				rs.named = true
				continue
			}
			matcher, err := (geomatch.Compiler{GeoData: geo}).Compile([]string{text})
			if err != nil {
				if !errors.Is(err, geomatch.ErrGeoData) || skipped != nil && !skipped[s] {
					return nil, &FieldError{Field: fmt.Sprintf("Rules[%d]", i), Err: err}
				}
				missingNames[text] = true
				rs.skipped = append(rs.skipped, s)
				continue
			}
			rs.named = true
			rs.names = append(rs.names, nameRule{matcher: matcher, action: r.Action})
		}
	}
	slices.Sort(rs.bits4)
	slices.Sort(rs.bits6)
	return rs, nil
}

func parseRules(texts []string, dnsOff bool) ([]Rule, Errors) {
	parsed := make([]Rule, 0, len(texts))
	var invalid Errors
	for i, text := range texts {
		r, err := parseRule(text)
		if err == nil {
			switch {
			case r.Kind == kMatch && i != len(texts)-1:
				err = errors.New("MATCH must be the last rule")
			case dnsOff && r.named():
				err = errors.New("name rules require real or fake-ip DNS")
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
func (rs *Rules) Name(name string) (a Action, ok bool) {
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
