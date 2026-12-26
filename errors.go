// Package splitroute implements domain- and address-based packet interception.
//
// An [Engine] compiles the rules, answers DNS queries it finds in the
// packets and rewrites packets to and from fake addresses. It opens no
// device and changes nothing on the host. The caller does that: it installs
// each [Plan], reads it back and reports the result.
//
// # One device
//
// Call [New], [Engine.Start] and [Engine.Attach] with a [Port]. Install
// [Attachment.Plan] on each callback of [Attachment.Watch] and report the
// generation that was read back with [Attachment.Ack], per family. An answer
// with a real address for a tunneled name waits for that report, so that the
// first connection takes the new route. Pass every packet read from the
// device to [Attachment.Outbound] and every packet for it to
// [Attachment.Inbound], and send it only on [Pass].
//
// # Several ports
//
// [Port].Claims holds what a port is authorized for: prefixes, local
// includes and DNS suffixes. The exit carries the default routes. A fake
// address belongs to the port that the rule names as [Decision].Exit, else
// to the one with the longest matching suffix, else to the exit. A packet
// redirected to another port arrives at OnForward of that port. OnSource
// picks its local address if the ports are interfaces of their own. Removing
// a port invalidates its fake addresses and flows.
//
// If the ports share a device, its owner uses [Engine.Watch], installs one
// [Engine.DevicePlan] and acknowledges its generation to each port.
// [Engine.Select] finds the port of a packet: a prefix bound by a rule first
// ([ExitPrefixer]), then the longest claimed prefix, then the order of
// [Engine.SetOrder], then the exit.
//
// # DNS over TCP
//
// The kernel handles TCP: OnListenTCP of [Config] opens a wildcard listener
// in the network namespace of the device, without a socket mark. It follows
// the same policy as UDP. For IPv6 the engine uses a peer address of its
// own, [Settings].TCPSource6, which nothing else may use.
//
// # Transport and exit
//
// The connections that carry the tunnel must not enter it. Bind them and the
// local DNS sockets to the physical path, name their peers with
// [Engine.SetTransportPeers], and allow them in the guard before
// acknowledging the plan. Call [Attachment.ReportLoop] if the system still
// sends one into the tunnel. [Engine.SetEgress] chooses the exit; OnGuard
// supplies DNS capture and the kill switch.
//
// Callbacks have to be short. Resolver callbacks must honor their context,
// or detaching a port waits for them.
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
