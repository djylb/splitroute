package splitroute_test

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/djylb/dnsx"

	"github.com/djylb/splitroute"
)

func TestClampTTL(t *testing.T) {
	t.Parallel()
	for in, want := range map[time.Duration]time.Duration{
		0: splitroute.MinTTLForTest, time.Second: splitroute.MinTTLForTest, 30 * time.Second: 30 * time.Second,
		splitroute.MaxTTLForTest: splitroute.MaxTTLForTest, 24 * time.Hour: splitroute.MaxTTLForTest,
	} {
		if got := splitroute.ClampTTLForTest(in); got != want {
			t.Errorf("clampTTL(%v) = %v, want %v", in, got, want)
		}
	}
}

func TestDNSRecordTTL(t *testing.T) {
	t.Parallel()
	h := newHarness(t, splitroute.Settings{DNS: splitroute.DNSFakeIP, Rules: []string{corpTunnelRule, matchDirectRule}}, nil)
	for _, tc := range []struct {
		name string
		ip   string
		ttl  time.Duration
		typ  dnsx.Type
	}{
		{name: "DB.corp.lan", ip: "198.18.0.2", ttl: splitroute.FakeTTL, typ: dnsx.TypeA},
		{name: directName, ip: "192.0.2.1", ttl: splitroute.RealTTLForTest, typ: dnsx.TypeA},
		{name: directName, ip: "2001:db8::1", ttl: splitroute.RealTTLForTest, typ: dnsx.TypeAAAA},
	} {
		payload := h.askWire(t, tc.name, tc.typ)
		response, err := dnsx.ParseResponse(payload, dnsx.Question{Name: tc.name, Type: tc.typ, ID: 7})
		if err != nil {
			t.Fatal(err)
		}
		if response.RCode != dnsx.RCodeOK || len(response.Answers) != 1 {
			t.Fatalf("%s type %d: %+v", tc.name, tc.typ, response)
		}
		record := response.Answers[0]
		ip, ok := netip.AddrFromSlice(record.Data)
		if !ok || ip.String() != tc.ip || record.Name != strings.ToLower(tc.name)+"." || record.Type != tc.typ || record.TTL != tc.ttl {
			t.Fatalf("%s type %d: got %+v (IP %v), want IP %s and TTL %v", tc.name, tc.typ, record, ip, tc.ip, tc.ttl)
		}
	}
}
