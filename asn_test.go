package splitroute_test

import (
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/djylb/geomatch"

	"github.com/djylb/splitroute"
)

func TestASNRules(t *testing.T) {
	t.Parallel()
	for _, bad := range []string{"IP-ASN,x,tunnel", "IP-ASN,0,tunnel", "IP-ASN,AS,tunnel", "IP-ASN,-5,tunnel"} {
		if _, err := splitroute.ParseRule(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	for in, want := range map[string]string{"IP-ASN,64500,direct": "64500", "IP-ASN, as64500 ,direct": "64500", "IP-ASN,!AS64500,direct": "!64500"} {
		if r, err := splitroute.ParseRule(in); err != nil || r.Value != want {
			t.Errorf("%q = %+v, %v", in, r, err)
		}
	}
}

func TestASNRouteCompilation(t *testing.T) {
	t.Parallel()
	name := filepath.Join(t.TempDir(), "asn.csv")
	if err := os.WriteFile(name, []byte("10.0.0.0/8,64500\n198.51.100.0/24,64520\n198.51.101.0/24,64520\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rules := []string{"IP-ASN,AS64520,tunnel", "IP-ASN,!64500,tunnel", "IP-ASN,64999,tunnel", "IP-ASN,64500,direct"}
	rs, err := splitroute.Compile(splitroute.RulesConfig{Geo: geomatch.NewGeoData(geomatch.GeoFiles{ASN: name}), Rules: rules})
	if err != nil {
		t.Fatal(err)
	}
	st := rs.Status()
	if !st.NeedsASN || st.NeedsGeoIP || st.NeedsGeoSite || st.GeoIPRoutes != 2 ||
		!slices.Equal(st.Skipped, []string{rules[1], rules[2]}) {
		t.Fatalf("status = %+v", st)
	}
	if got := rs.Prefixes(splitroute.Tunnel); !slices.Equal(got, []netip.Prefix{pfx("198.51.100.0/23")}) {
		t.Fatalf("tunnel = %v", got)
	}
	if got := rs.Prefixes(splitroute.Direct); !slices.Equal(got, []netip.Prefix{pfx("10.0.0.0/8")}) {
		t.Fatalf("direct = %v", got)
	}
	checkASNLimits(t, name, rules)
}

func checkASNLimits(t *testing.T, name string, rules []string) {
	t.Helper()
	// Past the cap, ASN routes are dropped like GEOIP ones.
	rs, err := splitroute.Compile(splitroute.RulesConfig{Geo: geomatch.NewGeoData(geomatch.GeoFiles{ASN: name}), Rules: rules[3:], GeoIPRoutesMax: 1})
	if err != nil {
		t.Fatal(err)
	}
	if rs.Status().GeoIPRoutes != 1 {
		t.Fatalf("capped = %+v", rs.Status())
	}
	// Without a file the rule is skipped.
	rs, err = splitroute.Compile(splitroute.RulesConfig{Rules: rules[:1]})
	if err != nil {
		t.Fatalf("no file: %v", err)
	}
	if st := rs.Status(); !st.NeedsASN || len(st.Skipped) != 1 {
		t.Fatalf("no file = %+v", st)
	}
}
