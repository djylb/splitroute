package splitroute_test

import (
	"net/netip"
	"testing"
	"testing/synctest"

	"github.com/djylb/splitroute"
)

func TestAuditDispatchHonorsEarlierSpecificRule(t *testing.T) {
	t.Parallel()
	for _, action := range []string{"tunnel", "reject"} {
		t.Run(action, func(t *testing.T) {
			t.Parallel()
			settings := splitroute.Settings{Rules: []string{
				"IP-CIDR,192.0.2.0/24," + action,
				"IP-CIDR,192.0.0.0/16,direct",
			}}
			engine, scope := startDispatchEngine(t, settings)
			port := attachDispatchPort(t, engine, scope, splitroute.Port{Name: "policy"})
			if got := engine.Select(addr("192.0.2.1"), port); got != port {
				t.Fatalf("earlier /24 %s rule lost to later /16 direct rule", action)
			}
			if got := engine.Select(addr("192.0.3.1"), port); got != nil {
				t.Fatal("the rest of the direct range must remain excluded")
			}
			settings.Exclude = []netip.Prefix{pfx("192.0.2.0/24")}
			if err := engine.SetPolicy(settings); err != nil {
				t.Fatal(err)
			}
			if got := engine.Select(addr("192.0.2.1"), port); got != nil {
				t.Fatal("an explicit exclusion must keep precedence")
			}
		})
	}
}

func TestAuditMappedCIDRRejected(t *testing.T) {
	t.Parallel()
	for _, text := range []string{
		"IP-CIDR,::ffff:192.0.2.0/120,tunnel",
		"IP-CIDR,::ffff:192.0.2.0/120,reject",
	} {
		if _, err := splitroute.ParseRule(text); err == nil {
			t.Errorf("accepted mapped prefix that the unmapped address lookup cannot match: %q", text)
		}
	}
}

func TestAuditQueuedForwardAfterTransportPeerChange(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) { checkQueuedForward(t, "transport") })
}
