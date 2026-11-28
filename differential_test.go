package splitroute

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"strings"
	"testing"

	"os"
)

// Record DNS decisions and projected routes from the reference implementation.
func TestPolicyDifferential(t *testing.T) {
	r := rand.New(rand.NewPCG(144, 147))
	var digests bytes.Buffer
	rules := []string{"DOMAIN,a.example", "DOMAIN-SUFFIX,example", "DOMAIN-KEYWORD,test", "IP-CIDR,10.0.0.0/8", "IP-CIDR,10.1.0.0/16", "GEOIP,private", "GEOIP,unknown", "GEOSITE,unknown"}
	actions := []string{"direct", "tunnel", "reject"}
	names := []string{"a.example", "a.example.", "A.EXAMPLE", "b.a.example", "test.other", "other", "10.1.0.1", "a.example:443"}
	var private []netip.Prefix
	for _, s := range strings.Fields("0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.168.0.0/16 224.0.0.0/4 240.0.0.0/4 ::1/128 fc00::/7 fe80::/10 ff00::/8") {
		private = append(private, netip.MustParsePrefix(s))
	}
	for range 64 {
		var out bytes.Buffer
		var lines []string
		for range r.IntN(15) {
			lines = append(lines, rules[r.IntN(len(rules))]+","+actions[r.IntN(len(actions))])
		}
		if r.IntN(2) == 0 {
			lines = append(lines, "MATCH,"+actions[r.IntN(len(actions))])
		}
		rs, err := Compile(RulesConfig{Rules: lines, PrivatePrefixes: private})
		if err != nil {
			t.Fatal(err)
		}
		status := rs.Status()
		fmt.Fprintf(&out, "%v %v %v %v %t %t %t", rs.Prefixes(Direct), rs.Prefixes(Tunnel), rs.Prefixes(Reject), rs.Status().Skipped, rs.Named(), status.NeedsGeoIP, status.NeedsGeoSite)
		for _, n := range names {
			a, ok := rs.Name(n)
			fmt.Fprintf(&out, " %v/%t", a, ok)
		}
		fmt.Fprintf(&digests, "%x\n", sha256.Sum256(out.Bytes()))
	}
	want, err := os.ReadFile("testdata/policy.golden")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(want, digests.Bytes()) {
		t.Fatalf("policy changed across the reference cases:\n%s", digests.Bytes())
	}
}
