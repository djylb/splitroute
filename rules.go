package splitroute

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/djylb/geomatch"
)

// Action is what a rule does with the traffic it matches.
type Action uint8

// Actions.
const (
	// Direct leaves the traffic on the host's routes (not intercepted).
	Direct Action = iota
	// Tunnel sends it through the channel (its provider still checks the
	// target table).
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
	}
	return "direct"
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
	kMatch   = "MATCH"
)

// Rule is one parsed rule: TYPE,VALUE,ACTION (MATCH,ACTION).
type Rule struct {
	Kind   string
	Value  string
	Action Action
	prefix netip.Prefix // IP-CIDR
}

// ParseRule parses one rule; an unknown kind is an error (客户端 §16.5:
// unsupported rule types refuse to start).
func ParseRule(s string) (Rule, error) {
	r, err := parseRule(s)
	if err != nil {
		return Rule{}, &FieldError{Field: "rule", Err: err}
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
	case kCIDR:
		p, err := netip.ParsePrefix(r.Value)
		if err != nil {
			return Rule{}, fmt.Errorf("IP-CIDR value %q: not a CIDR", r.Value)
		}
		r.prefix = p.Masked()
	default:
		return Rule{}, fmt.Errorf("rule type %q: not supported (DOMAIN, DOMAIN-SUFFIX, DOMAIN-KEYWORD, GEOSITE, IP-CIDR, GEOIP, MATCH)", r.Kind)
	}
	return r, nil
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

// DefaultGeoIPRoutes is the default of intercept.geoip_routes_max: the
// routes GEOIP rules expand to at most.
const DefaultGeoIPRoutes = 20000

// Rules is a compiled rule list. Name rules decide DNS questions, first
// hit from the top (geomatch, the matcher of policy.scope; GEOSITE from
// the geodata); IP rules become routes: an IP-CIDR range, or the ranges
// a GEOIP rule expands to from the geodata, goes into the device (tunnel,
// reject) or stays on the host's routes (direct), unless an earlier IP
// rule's range already covers it (first hit = the kernel's longest
// prefix with shadowed ranges left out). The GEOIP ranges count against a
// cap; those past it are left out (GeoIPDropped). MATCH is the action of
// names no rule hits. Rules whose geodata is missing are skipped and
// listed in Skipped.
type Rules struct {
	names        []nameRule
	ip           map[netip.Prefix]Action
	bits4, bits6 []int
	Tunnel       []netip.Prefix
	Direct       []netip.Prefix
	Reject       []netip.Prefix
	Skipped      []string
	// GeoIPRoutes are the GEOIP ranges in effect, GeoIPDropped those
	// past the cap.
	GeoIPRoutes, GeoIPDropped int
	named                     bool
	geoIP, geoSite            bool // GEOIP (but PRIVATE) or GEOSITE rules are present
}

// RulesConfig configures rule compilation against a geodata snapshot.
type RulesConfig struct {
	Geo            *geomatch.GeoData
	Rules          []string
	GeoIPRoutesMax int
	// PrivatePrefixes overrides built-in GEOIP,PRIVATE when Geo is nil.
	PrivatePrefixes []netip.Prefix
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
			rs.Tunnel = append(rs.Tunnel, p)
		case Direct:
			rs.Direct = append(rs.Direct, p)
		case Reject:
			rs.Reject = append(rs.Reject, p)
		}
		return true
	}
	matched := false
	missingNames := make(map[string]bool)
	for i, s := range rules {
		r, err := parseRule(s)
		if err != nil {
			return nil, &FieldError{Field: fmt.Sprintf("rules[%d]", i), Err: err}
		}
		if matched {
			return nil, &FieldError{Field: fmt.Sprintf("rules[%d]", i), Err: errors.New("MATCH must be the last rule")}
		}
		switch {
		case r.Kind == kMatch:
			matched = true
			rs.names = append(rs.names, nameRule{action: r.Action})
		case r.Kind == kCIDR:
			addIP(r.prefix, r.Action)
		case r.Kind == kGeoIP && r.Value == "private" && fallback && c.PrivatePrefixes != nil:
			for _, p := range c.PrivatePrefixes {
				if !p.IsValid() || p.Addr().Is4In6() {
					return nil, &FieldError{Field: "private prefixes", Err: errors.New("invalid IP prefix")}
				}
				addIP(p.Masked(), r.Action)
			}
		case r.Kind == kGeoIP:
			rs.geoIP = rs.geoIP || r.Value != "private"
			g, err := geo.LoadIP("", r.Value)
			if err != nil && skipped != nil && !skipped[s] {
				return nil, &FieldError{Field: fmt.Sprintf("rules[%d]", i), Err: err}
			}
			if err != nil || g.Inverse {
				rs.Skipped = append(rs.Skipped, s) // no geodata, or an inverse entry (not a set of routes)
				continue
			}
			for _, p := range g.Prefixes {
				if geoMax > 0 && rs.GeoIPRoutes >= geoMax {
					rs.GeoIPDropped++
					continue
				}
				if addIP(p.Masked(), r.Action) {
					rs.GeoIPRoutes++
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
					return nil, &FieldError{Field: fmt.Sprintf("rules[%d]", i), Err: err}
				}
				missingNames[text] = true
				rs.Skipped = append(rs.Skipped, s)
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

// NeedsGeo reports whether the rules read the geoip and geosite files.
func (rs *Rules) NeedsGeo() (ip, site bool) { return rs.geoIP, rs.geoSite }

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
