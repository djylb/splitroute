package splitroute

import (
	"fmt"
	"net/netip"
	"slices"
)

// DNSMode chooses how DNS queries and matching names are handled.
type DNSMode uint8

// DNS modes.
const (
	DNSOff DNSMode = iota
	// DNSReal answers with the host's own resolution; names hit by a
	// tunnel rule get host routes into the device for their addresses.
	DNSReal
	// DNSFakeIP answers names hit by a tunnel rule with an address of
	// the pool, mapped to an address resolved by the attached device.
	DNSFakeIP
)

// ParseDNSMode parses a DNS mode ("" is off).
func ParseDNSMode(s string) (DNSMode, error) {
	switch s {
	case "", "off":
		return DNSOff, nil
	case "real":
		return DNSReal, nil
	case "fake-ip":
		return DNSFakeIP, nil
	}
	return 0, &FieldError{Field: "DNS", Err: fmt.Errorf("%q: %w", s, errDNSMode)}
}

// DefaultPool returns the default IPv4 pool, from the RFC 2544 benchmarking range.
func DefaultPool() netip.Prefix { return netip.MustParsePrefix("198.18.0.0/16") }

// Settings configure the routing policy and DNS mode.
type Settings struct {
	// TCPSource6 overrides the synthetic peer address used for redirected IPv6
	// TCP DNS. The default is fd73:7264:6e73::1. Choose a dedicated address
	// outside the deployment's other routes and address assignments.
	TCPSource6 netip.Addr
	// Pool is the IPv4 range used for DNS and fake addresses. Its first
	// usable address serves DNS. Fake addresses use the remaining usable addresses.
	Pool netip.Prefix
	// Exit names the port that should carry all traffic, including DNS.
	// Empty leaves egress selection to the routing policy. Choice can override it.
	Exit    string
	Include []netip.Prefix
	Exclude []netip.Prefix
	Rules   []string
	// GeoIPRoutesMax limits GEOIP expansion. Zero uses DefaultGeoIPRoutes.
	// A negative value removes the limit.
	GeoIPRoutesMax int
	Global         bool
	DNS            DNSMode
	// NoKillSwitch allows fallback to system routing when the exit is lost.
	NoKillSwitch bool
	// LANTunnel also intercepts LAN traffic where the routing plan covers it.
	LANTunnel bool
}

// Active reports anything to intercept.
func (s Settings) Active() bool {
	return s.Global || s.Exit != "" || len(s.Include) > 0 || len(s.Rules) > 0 || s.DNS != DNSOff
}

// DNSAddr is the address the engine answers DNS on: the pool's first usable
// address.
func (s Settings) DNSAddr() netip.Addr { return s.Prefix().Addr().Next() }

// Prefix returns the masked IPv4 pool or DefaultPool.
func (s Settings) Prefix() netip.Prefix {
	if !s.Pool.IsValid() {
		return DefaultPool()
	}
	return s.Pool.Masked()
}

// Validate checks the settings; name rules need a dns mode.
func (s Settings) Validate() error {
	var invalid Errors
	if s.DNS > DNSFakeIP {
		invalid = append(invalid, &FieldError{Field: "DNS", Err: errUnknownDNSMode})
	}
	invalid = s.validateRoutePrefixes(invalid)
	p := s.Prefix()
	if !p.Addr().Is4() || p.Bits() > 30 {
		invalid = append(invalid, &FieldError{Field: "Pool", Err: errIPv4Pool})
	}
	if a := s.TCPSource6; a.IsValid() && (!a.Is6() || a.Is4In6() || !a.IsGlobalUnicast() || a.Zone() != "") {
		invalid = append(invalid, &FieldError{Field: "TCPSource6", Err: errTCPSource6})
	}
	_, ruleErrors := parseRules(s.Rules, s.DNS == DNSOff)
	invalid = append(invalid, ruleErrors...)
	if len(invalid) != 0 {
		return invalid
	}
	return nil
}

func (s Settings) validateRoutePrefixes(invalid Errors) Errors {
	for _, group := range []struct {
		field    string
		prefixes []netip.Prefix
	}{{"Include", s.Include}, {"Exclude", s.Exclude}} {
		for i, p := range group.prefixes {
			if !p.IsValid() || p.Addr().Is4In6() {
				invalid = append(invalid, &FieldError{Field: fmt.Sprintf("%s[%d]", group.field, i), Err: errInvalidPrefix})
			}
		}
	}
	return invalid
}

// Settings returns a copy of the current policy.
func (m *Engine) Settings() Settings {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.set
	s.Include, s.Exclude, s.Rules = slices.Clone(s.Include), slices.Clone(s.Exclude), slices.Clone(s.Rules)
	return s
}
