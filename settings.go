package splitroute

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
)

// DNSMode is intercept.dns.mode.
type DNSMode uint8

// DNS modes.
const (
	DNSOff DNSMode = iota
	// DNSReal answers with the host's own resolution; names hit by a
	// tunnel rule get host routes into the device for their addresses.
	DNSReal
	// DNSFakeIP answers names hit by a tunnel rule with an address of
	// the pool, mapped to the exit side's resolution (dns.resolve).
	DNSFakeIP
)

// ParseDNSMode parses dns.mode ("" is off).
func ParseDNSMode(s string) (DNSMode, error) {
	switch s {
	case "", "off":
		return DNSOff, nil
	case "real":
		return DNSReal, nil
	case "fake-ip":
		return DNSFakeIP, nil
	}
	return 0, &FieldError{Field: "dns.mode", Err: fmt.Errorf("%q: want off, real or fake-ip", s)}
}

// DefaultPool is the dns.pool default: the benchmarking range (RFC 2544),
// never used on real networks.
var DefaultPool = netip.MustParsePrefix("198.18.0.0/16")

// Settings configure the routing policy and DNS mode.
type Settings struct {
	Include []netip.Prefix
	Exclude []netip.Prefix
	Rules   []string
	// Exit is intercept.exit: the access end (its local form name) used
	// as the exit: everything is intercepted into it, DNS
	// included; "" none. The operator's exit.use and exit.off override
	// it.
	Exit string
	// Pool is dns.pool: an IPv4 range; its first address is the DNS
	// address the engine answers on (both dns modes), the rest the fake
	// addresses (fake-ip).
	Pool   netip.Prefix
	Global bool
	DNS    DNSMode
	// NoKillSwitch is intercept.no_kill_switch: when the exit is
	// lost, traffic falls back to the host's routes instead of being
	// unreachable.
	NoKillSwitch bool
	// LANTunnel is intercept.lan tunnel: the local network
	// is intercepted too where the plan covers it (global, an exit);
	// false (direct, the default) keeps it on the host's routes.
	LANTunnel bool
	// GeoIPRoutesMax is intercept.geoip_routes_max: the routes GEOIP
	// rules expand to at most (0 = DefaultGeoIPRoutes, negative = no
	// cap).
	GeoIPRoutesMax int
}

// Active reports anything to intercept.
func (s Settings) Active() bool {
	return s.Global || s.Exit != "" || len(s.Include) > 0 || len(s.Rules) > 0 || s.DNS != DNSOff
}

// DNSAddr is the address the engine answers DNS on: the pool's first usable
// address.
func (s Settings) DNSAddr() netip.Addr { return s.Prefix().Addr().Next() }

func (s Settings) Prefix() netip.Prefix {
	if !s.Pool.IsValid() {
		return DefaultPool
	}
	return s.Pool.Masked()
}

// Validate checks the settings; name rules need a dns mode.
func (s Settings) Validate() error {
	if s.DNS > DNSFakeIP {
		return &FieldError{Field: "dns.mode", Err: errors.New("unknown mode")}
	}
	for _, prefixes := range [][]netip.Prefix{s.Include, s.Exclude} {
		for _, p := range prefixes {
			if !p.IsValid() || p.Addr().Is4In6() {
				return &FieldError{Field: "prefixes", Err: errors.New("invalid IP prefix")}
			}
		}
	}

	p := s.Prefix()
	if !p.Addr().Is4() || p.Bits() > 30 {
		return &FieldError{Field: "dns.pool", Err: errors.New("want an IPv4 CIDR of at least 4 addresses")}
	}
	if _, err := Compile(RulesConfig{Rules: s.Rules, GeoIPRoutesMax: s.GeoIPRoutesMax}); err != nil {
		return err
	}
	if s.DNS == DNSOff {
		for _, r := range s.Rules {
			if x, err := ParseRule(r); err == nil && x.named() {
				return &FieldError{Field: "rules", Err: fmt.Errorf("%q needs real or fake-ip DNS", r)}
			}
		}
	}
	return nil
}

// Settings returns a copy of the current policy.
func (m *Engine) Settings() Settings {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.set
	s.Include, s.Exclude, s.Rules = slices.Clone(s.Include), slices.Clone(s.Exclude), slices.Clone(s.Rules)
	return s
}
