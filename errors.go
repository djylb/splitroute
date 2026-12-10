// Package splitroute implements domain- and address-based packet interception.
package splitroute

import (
	"errors"
	"strings"
)

// ErrInvalid identifies invalid configuration.
var ErrInvalid = errors.New("splitroute: invalid configuration")

// FieldError identifies an invalid configuration field.
type FieldError struct {
	Err   error
	Field string
}

func (e *FieldError) Error() string { return "splitroute: " + e.Field + ": " + e.Err.Error() }
func (e *FieldError) Unwrap() error { return e.Err }

// Is reports whether target identifies invalid configuration.
func (e *FieldError) Is(target error) bool { return target == ErrInvalid }

// ErrClosed reports an operation that requires an open engine.
var ErrClosed = errors.New("splitroute: closed")

// Errors contains the configuration errors found in one validation pass.
type Errors []*FieldError

func (es Errors) Error() string {
	var b strings.Builder
	b.WriteString("splitroute: ")
	for i, e := range es {
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteString(e.Field)
		b.WriteString(": ")
		b.WriteString(e.Err.Error())
	}
	return b.String()
}

func (es Errors) Unwrap() []error {
	out := make([]error, len(es))
	for i, e := range es {
		out[i] = e
	}
	return out
}

// Is reports whether the list contains invalid configuration errors.
func (es Errors) Is(target error) bool { return len(es) != 0 && target == ErrInvalid }

var (
	errNonnegative       = errors.New("must be nonnegative")
	errRequired          = errors.New("required")
	errInvalidCursor     = errors.New("splitroute: invalid fake-IP cursor")
	errNoIPv4            = errors.New("no IPv4 address")
	errChoiceMode        = errors.New("unknown selection mode")
	errChoicePort        = errors.New("a port is required only in ChoiceUse mode")
	errTransportEndpoint = errors.New("invalid transport endpoint")
	errDNSMode           = errors.New("want off, real or fake-ip")
	errUnknownDNSMode    = errors.New("unknown mode")
	errInvalidPrefix     = errors.New("invalid IP prefix")
	errIPv4Pool          = errors.New("want an IPv4 CIDR of at least 4 addresses")
	errTCPSource6        = errors.New("want an unzoned IPv6 unicast address")
	errTCPListener       = errors.New("splitroute: TCP DNS listener must have a wildcard address and nonzero port")
	errAction            = errors.New("want tunnel, direct or reject")
	errRuleSyntax        = errors.New("want TYPE,VALUE,ACTION or MATCH,ACTION")
	errRuleDomain        = errors.New("not a domain")
	errRuleCIDR          = errors.New("not a CIDR")
	errRuleKind          = errors.New("not supported (DOMAIN, DOMAIN-SUFFIX, DOMAIN-KEYWORD, GEOSITE, IP-CIDR, GEOIP, IP-ASN, MATCH)")
	errRuleASN           = errors.New("not an AS number")
	errASNAddresses      = errors.New("no addresses")
	errMatchPosition     = errors.New("MATCH must be the last rule")
	errNamedDNS          = errors.New("name rules require real or fake-ip DNS")

	errDNSEndpoint          = errors.New("want an unzoned unicast address and nonzero port")
	errDNSPoolEndpoint      = errors.New("only the first usable address in the pool can serve DNS")
	errDuplicateDNSEndpoint = errors.New("duplicate DNS endpoint")
)
