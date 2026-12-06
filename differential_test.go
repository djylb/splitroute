package splitroute_test

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"testing"

	"github.com/djylb/splitroute"
)

// Record DNS decisions and projected routes from the reference implementation.
func TestPolicyDifferential(t *testing.T) {
	t.Parallel()
	var digests []byte
	names := []string{"a.example", "a.example.", "A.EXAMPLE", "b.a.example", "test.other", "other", "10.1.0.1", "a.example:443"}
	private := []netip.Prefix{
		pfx("0.0.0.0/8"), pfx("10.0.0.0/8"), pfx("100.64.0.0/10"), pfx("127.0.0.0/8"),
		pfx("169.254.0.0/16"), pfx("172.16.0.0/12"), pfx("192.168.0.0/16"), pfx("224.0.0.0/4"),
		pfx("240.0.0.0/4"), pfx("::1/128"), pfx("fc00::/7"), pfx("fe80::/10"), pfx("ff00::/8"),
	}
	for policy := range strings.SplitSeq(differentialPolicies, "\n") {
		var lines []string
		if policy != "" {
			lines = strings.Split(policy, ";")
		}
		var out []byte
		rs, err := splitroute.Compile(splitroute.RulesConfig{Rules: lines, PrivatePrefixes: private})
		if err != nil {
			t.Fatal(err)
		}
		status := rs.Status()
		out = fmt.Appendf(out, "%v %v %v %v %t %t %t", rs.Prefixes(splitroute.Direct), rs.Prefixes(splitroute.Tunnel), rs.Prefixes(splitroute.Reject), rs.Status().Skipped, rs.Named(), status.NeedsGeoIP, status.NeedsGeoSite)
		for _, n := range names {
			a, ok := rs.Name(n)
			out = fmt.Appendf(out, " %v/%t", a, ok)
		}
		digests = fmt.Appendf(digests, "%x\n", sha256.Sum256(out))
	}
	want, err := os.ReadFile("testdata/policy.golden")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(want, digests) {
		t.Fatalf("policy changed across the reference cases:\n%s", digests)
	}
}

// differentialPolicies holds the original seeded inputs, one policy per line.
// Semicolons separate rules, and empty lines represent policies without rules.
const differentialPolicies = `IP-CIDR,10.0.0.0/8,direct;GEOIP,private,direct;GEOIP,private,tunnel;GEOIP,private,direct;DOMAIN-KEYWORD,test,tunnel;IP-CIDR,10.0.0.0/8,direct;GEOIP,private,direct;IP-CIDR,10.0.0.0/8,tunnel
DOMAIN,a.example,tunnel;DOMAIN-SUFFIX,example,reject;GEOSITE,unknown,reject;GEOIP,private,direct;IP-CIDR,10.0.0.0/8,direct;GEOIP,private,reject;GEOSITE,unknown,tunnel;MATCH,tunnel
GEOIP,private,tunnel;DOMAIN-KEYWORD,test,direct;IP-CIDR,10.1.0.0/16,reject;DOMAIN-KEYWORD,test,tunnel;DOMAIN-KEYWORD,test,reject;DOMAIN-KEYWORD,test,reject;IP-CIDR,10.0.0.0/8,direct;GEOIP,unknown,reject;GEOSITE,unknown,direct;DOMAIN-KEYWORD,test,reject;MATCH,direct
GEOIP,unknown,tunnel;DOMAIN-SUFFIX,example,reject;DOMAIN,a.example,reject;GEOIP,unknown,tunnel
MATCH,tunnel
DOMAIN-SUFFIX,example,reject;GEOIP,unknown,tunnel;GEOIP,private,direct;DOMAIN-KEYWORD,test,direct;DOMAIN,a.example,reject;GEOSITE,unknown,tunnel;IP-CIDR,10.1.0.0/16,tunnel;IP-CIDR,10.1.0.0/16,direct;DOMAIN-SUFFIX,example,reject;DOMAIN,a.example,tunnel;GEOIP,unknown,direct;DOMAIN-KEYWORD,test,tunnel;IP-CIDR,10.1.0.0/16,tunnel;DOMAIN-KEYWORD,test,tunnel
GEOSITE,unknown,tunnel;GEOIP,unknown,tunnel;GEOIP,unknown,direct;GEOSITE,unknown,tunnel;DOMAIN,a.example,direct;GEOIP,unknown,tunnel;IP-CIDR,10.1.0.0/16,tunnel;GEOIP,private,reject
GEOSITE,unknown,reject;IP-CIDR,10.0.0.0/8,tunnel;GEOIP,unknown,tunnel;DOMAIN-SUFFIX,example,direct;IP-CIDR,10.0.0.0/8,reject;GEOIP,unknown,reject;IP-CIDR,10.0.0.0/8,reject;GEOIP,private,tunnel;IP-CIDR,10.0.0.0/8,reject;GEOIP,private,direct;IP-CIDR,10.0.0.0/8,direct;GEOSITE,unknown,tunnel;GEOIP,unknown,tunnel;MATCH,reject
GEOIP,private,direct;GEOIP,private,direct;GEOSITE,unknown,tunnel;IP-CIDR,10.1.0.0/16,reject;GEOIP,unknown,tunnel;IP-CIDR,10.1.0.0/16,reject;DOMAIN,a.example,tunnel;GEOSITE,unknown,reject;DOMAIN-SUFFIX,example,direct

GEOIP,private,tunnel;IP-CIDR,10.1.0.0/16,tunnel
DOMAIN,a.example,reject;DOMAIN-SUFFIX,example,tunnel;DOMAIN,a.example,reject;DOMAIN,a.example,reject;GEOIP,unknown,tunnel;GEOSITE,unknown,reject;IP-CIDR,10.0.0.0/8,tunnel;MATCH,tunnel
IP-CIDR,10.0.0.0/8,direct;DOMAIN-SUFFIX,example,reject;GEOIP,private,tunnel;GEOIP,private,reject;DOMAIN-SUFFIX,example,reject;GEOSITE,unknown,direct;DOMAIN,a.example,tunnel;GEOIP,private,reject;GEOIP,unknown,tunnel;IP-CIDR,10.1.0.0/16,tunnel;DOMAIN-KEYWORD,test,reject
GEOIP,private,direct;GEOIP,unknown,tunnel;IP-CIDR,10.0.0.0/8,reject;GEOIP,private,tunnel;DOMAIN,a.example,direct;GEOIP,private,tunnel;GEOSITE,unknown,tunnel;GEOSITE,unknown,reject;DOMAIN-KEYWORD,test,direct;MATCH,tunnel
IP-CIDR,10.1.0.0/16,direct;GEOIP,unknown,direct;GEOIP,unknown,reject;GEOIP,private,reject;GEOIP,unknown,direct;DOMAIN-KEYWORD,test,direct;DOMAIN,a.example,reject;DOMAIN-SUFFIX,example,direct;DOMAIN-SUFFIX,example,tunnel;GEOSITE,unknown,direct
IP-CIDR,10.0.0.0/8,reject;DOMAIN-KEYWORD,test,reject;IP-CIDR,10.1.0.0/16,reject;GEOSITE,unknown,direct;GEOSITE,unknown,tunnel;IP-CIDR,10.0.0.0/8,direct;IP-CIDR,10.1.0.0/16,direct;IP-CIDR,10.1.0.0/16,direct;MATCH,reject
IP-CIDR,10.0.0.0/8,direct;DOMAIN-KEYWORD,test,direct;DOMAIN-KEYWORD,test,reject;DOMAIN,a.example,reject;GEOIP,private,tunnel;DOMAIN-KEYWORD,test,tunnel;DOMAIN-KEYWORD,test,reject;DOMAIN-SUFFIX,example,tunnel;GEOSITE,unknown,direct;MATCH,tunnel
DOMAIN,a.example,tunnel;DOMAIN-KEYWORD,test,direct;GEOIP,unknown,direct;DOMAIN,a.example,direct;GEOIP,private,tunnel;DOMAIN-KEYWORD,test,reject;DOMAIN-SUFFIX,example,reject;DOMAIN,a.example,direct;DOMAIN-SUFFIX,example,direct;GEOIP,unknown,direct;GEOIP,private,direct;DOMAIN-KEYWORD,test,reject;IP-CIDR,10.0.0.0/8,direct
GEOIP,unknown,direct;DOMAIN,a.example,tunnel;DOMAIN-KEYWORD,test,tunnel;DOMAIN-KEYWORD,test,tunnel;DOMAIN-SUFFIX,example,tunnel;GEOSITE,unknown,tunnel;IP-CIDR,10.1.0.0/16,direct;GEOIP,unknown,reject
IP-CIDR,10.1.0.0/16,tunnel;IP-CIDR,10.1.0.0/16,tunnel;GEOSITE,unknown,reject;DOMAIN-KEYWORD,test,tunnel;DOMAIN-SUFFIX,example,direct;GEOIP,unknown,reject;GEOSITE,unknown,tunnel;DOMAIN-SUFFIX,example,direct;IP-CIDR,10.0.0.0/8,direct;MATCH,direct
IP-CIDR,10.0.0.0/8,tunnel;GEOIP,unknown,direct;MATCH,reject
GEOSITE,unknown,direct;GEOIP,unknown,reject;DOMAIN-SUFFIX,example,reject;DOMAIN,a.example,reject;DOMAIN,a.example,reject;IP-CIDR,10.0.0.0/8,tunnel;IP-CIDR,10.1.0.0/16,reject;IP-CIDR,10.1.0.0/16,direct;MATCH,reject
DOMAIN-KEYWORD,test,tunnel;GEOIP,private,tunnel;IP-CIDR,10.1.0.0/16,tunnel;DOMAIN,a.example,reject;IP-CIDR,10.0.0.0/8,direct;IP-CIDR,10.1.0.0/16,reject;GEOIP,private,direct;GEOSITE,unknown,direct
DOMAIN,a.example,tunnel;GEOIP,unknown,reject
DOMAIN,a.example,reject;IP-CIDR,10.0.0.0/8,reject;GEOIP,unknown,reject;GEOIP,private,direct;DOMAIN-SUFFIX,example,tunnel;DOMAIN,a.example,tunnel;MATCH,direct
GEOIP,private,direct;DOMAIN-KEYWORD,test,direct;GEOSITE,unknown,tunnel;GEOSITE,unknown,tunnel;GEOIP,unknown,direct;DOMAIN-KEYWORD,test,direct;IP-CIDR,10.1.0.0/16,reject;DOMAIN,a.example,tunnel;MATCH,reject
DOMAIN,a.example,reject;MATCH,reject
GEOIP,private,tunnel;DOMAIN-KEYWORD,test,tunnel;DOMAIN,a.example,tunnel;DOMAIN-SUFFIX,example,reject;DOMAIN-SUFFIX,example,direct;GEOSITE,unknown,direct;DOMAIN,a.example,reject;GEOIP,private,direct;IP-CIDR,10.1.0.0/16,tunnel;GEOIP,private,direct;GEOSITE,unknown,tunnel;IP-CIDR,10.1.0.0/16,direct;DOMAIN,a.example,reject;GEOIP,private,reject;MATCH,direct
MATCH,direct
MATCH,tunnel
GEOIP,private,tunnel;GEOSITE,unknown,reject;IP-CIDR,10.1.0.0/16,direct;IP-CIDR,10.0.0.0/8,reject;GEOSITE,unknown,reject;DOMAIN,a.example,tunnel;DOMAIN-KEYWORD,test,reject;DOMAIN,a.example,direct;DOMAIN,a.example,direct;DOMAIN-KEYWORD,test,reject;GEOSITE,unknown,tunnel;DOMAIN-SUFFIX,example,direct;MATCH,reject
GEOIP,private,direct;DOMAIN-SUFFIX,example,direct;GEOIP,private,direct;GEOIP,private,tunnel;GEOIP,unknown,reject
GEOIP,unknown,direct;GEOIP,unknown,tunnel;DOMAIN-SUFFIX,example,tunnel;DOMAIN-SUFFIX,example,tunnel;IP-CIDR,10.0.0.0/8,reject;GEOSITE,unknown,tunnel;DOMAIN,a.example,tunnel
IP-CIDR,10.1.0.0/16,tunnel;GEOIP,private,tunnel;GEOIP,unknown,direct;GEOSITE,unknown,reject;GEOIP,unknown,direct;GEOIP,private,tunnel;GEOIP,private,reject;IP-CIDR,10.1.0.0/16,tunnel;DOMAIN-SUFFIX,example,direct;MATCH,tunnel
GEOSITE,unknown,reject;IP-CIDR,10.1.0.0/16,reject;GEOSITE,unknown,tunnel;GEOSITE,unknown,reject;DOMAIN-KEYWORD,test,direct;GEOSITE,unknown,reject;GEOIP,unknown,direct
DOMAIN-KEYWORD,test,reject;IP-CIDR,10.0.0.0/8,direct;IP-CIDR,10.1.0.0/16,reject;IP-CIDR,10.1.0.0/16,tunnel;GEOIP,unknown,direct;GEOIP,private,reject;MATCH,reject
MATCH,reject
GEOSITE,unknown,direct;IP-CIDR,10.0.0.0/8,direct;GEOSITE,unknown,direct;GEOIP,unknown,direct;DOMAIN-KEYWORD,test,tunnel;IP-CIDR,10.0.0.0/8,direct;IP-CIDR,10.1.0.0/16,direct;GEOIP,private,tunnel
DOMAIN-KEYWORD,test,direct;GEOIP,private,reject;DOMAIN-SUFFIX,example,direct;DOMAIN-KEYWORD,test,reject;DOMAIN,a.example,direct;DOMAIN-KEYWORD,test,reject;DOMAIN-KEYWORD,test,direct;DOMAIN-SUFFIX,example,direct
GEOIP,private,tunnel;GEOSITE,unknown,tunnel;DOMAIN-SUFFIX,example,tunnel;GEOIP,private,tunnel;GEOIP,private,tunnel;DOMAIN,a.example,direct;GEOSITE,unknown,reject;GEOIP,unknown,direct;DOMAIN,a.example,reject;GEOSITE,unknown,reject;DOMAIN,a.example,tunnel;IP-CIDR,10.0.0.0/8,tunnel;IP-CIDR,10.1.0.0/16,reject;DOMAIN,a.example,tunnel;MATCH,reject
GEOSITE,unknown,tunnel;GEOIP,private,tunnel;GEOIP,unknown,direct;GEOIP,private,reject;IP-CIDR,10.0.0.0/8,reject;DOMAIN-KEYWORD,test,direct;GEOIP,private,direct;MATCH,tunnel
DOMAIN-SUFFIX,example,direct;IP-CIDR,10.0.0.0/8,reject;DOMAIN-SUFFIX,example,direct;MATCH,direct
GEOIP,private,direct;IP-CIDR,10.0.0.0/8,direct;DOMAIN-KEYWORD,test,direct;DOMAIN-SUFFIX,example,direct;IP-CIDR,10.0.0.0/8,tunnel;GEOSITE,unknown,reject;IP-CIDR,10.1.0.0/16,tunnel;DOMAIN,a.example,reject;DOMAIN,a.example,reject;GEOSITE,unknown,tunnel;DOMAIN,a.example,reject;DOMAIN,a.example,direct;GEOSITE,unknown,direct;GEOSITE,unknown,reject
GEOSITE,unknown,tunnel;GEOSITE,unknown,tunnel;IP-CIDR,10.0.0.0/8,direct;GEOIP,unknown,tunnel;DOMAIN-SUFFIX,example,reject;GEOIP,unknown,reject;GEOIP,private,reject;IP-CIDR,10.0.0.0/8,direct;GEOIP,unknown,tunnel;IP-CIDR,10.0.0.0/8,tunnel;GEOSITE,unknown,reject;GEOIP,unknown,reject;IP-CIDR,10.0.0.0/8,reject;GEOIP,unknown,direct
DOMAIN-SUFFIX,example,tunnel;DOMAIN-KEYWORD,test,tunnel;GEOIP,private,reject;IP-CIDR,10.1.0.0/16,direct;IP-CIDR,10.1.0.0/16,reject;DOMAIN-SUFFIX,example,reject;GEOSITE,unknown,reject;DOMAIN-KEYWORD,test,direct;DOMAIN-SUFFIX,example,direct;IP-CIDR,10.1.0.0/16,direct;DOMAIN,a.example,reject;GEOSITE,unknown,direct
MATCH,direct

DOMAIN-KEYWORD,test,reject;DOMAIN-SUFFIX,example,reject;GEOIP,private,tunnel;IP-CIDR,10.0.0.0/8,tunnel;DOMAIN-KEYWORD,test,tunnel;DOMAIN,a.example,tunnel;DOMAIN-KEYWORD,test,reject;DOMAIN,a.example,reject;DOMAIN-SUFFIX,example,direct;IP-CIDR,10.0.0.0/8,direct;IP-CIDR,10.0.0.0/8,reject;GEOSITE,unknown,reject;GEOSITE,unknown,tunnel;DOMAIN-SUFFIX,example,tunnel;MATCH,reject
GEOIP,unknown,tunnel;IP-CIDR,10.1.0.0/16,tunnel;GEOIP,private,direct;GEOIP,unknown,direct;MATCH,reject
GEOIP,private,tunnel;GEOIP,unknown,reject;GEOIP,private,reject;DOMAIN-SUFFIX,example,direct
MATCH,tunnel
IP-CIDR,10.0.0.0/8,tunnel;GEOIP,private,direct;IP-CIDR,10.1.0.0/16,reject;IP-CIDR,10.1.0.0/16,reject;DOMAIN-KEYWORD,test,reject;GEOIP,unknown,tunnel;DOMAIN-KEYWORD,test,reject;DOMAIN-SUFFIX,example,tunnel;GEOIP,unknown,reject;GEOIP,private,tunnel;GEOSITE,unknown,tunnel
GEOIP,private,reject
GEOSITE,unknown,direct;DOMAIN-KEYWORD,test,reject;DOMAIN-SUFFIX,example,tunnel;DOMAIN,a.example,direct;IP-CIDR,10.1.0.0/16,tunnel;DOMAIN,a.example,reject;MATCH,tunnel
DOMAIN-KEYWORD,test,tunnel;DOMAIN-KEYWORD,test,direct;GEOSITE,unknown,tunnel;IP-CIDR,10.0.0.0/8,reject;GEOIP,unknown,direct;DOMAIN,a.example,tunnel;IP-CIDR,10.0.0.0/8,tunnel;GEOIP,unknown,tunnel;IP-CIDR,10.1.0.0/16,tunnel
DOMAIN-KEYWORD,test,direct;IP-CIDR,10.1.0.0/16,tunnel;IP-CIDR,10.0.0.0/8,tunnel;GEOSITE,unknown,reject;IP-CIDR,10.1.0.0/16,reject;DOMAIN,a.example,reject;DOMAIN,a.example,tunnel
GEOIP,private,tunnel;DOMAIN-KEYWORD,test,reject;GEOIP,private,reject;IP-CIDR,10.1.0.0/16,direct;DOMAIN-KEYWORD,test,tunnel;GEOSITE,unknown,tunnel;DOMAIN,a.example,tunnel;DOMAIN-SUFFIX,example,direct;GEOIP,unknown,direct;IP-CIDR,10.1.0.0/16,direct;DOMAIN,a.example,reject
GEOIP,private,reject;GEOIP,private,tunnel;DOMAIN-SUFFIX,example,direct;GEOIP,private,direct;GEOIP,private,reject;IP-CIDR,10.1.0.0/16,reject;DOMAIN-SUFFIX,example,reject;DOMAIN-KEYWORD,test,reject;IP-CIDR,10.1.0.0/16,tunnel;DOMAIN,a.example,reject;MATCH,direct
IP-CIDR,10.0.0.0/8,reject;IP-CIDR,10.1.0.0/16,tunnel;DOMAIN-SUFFIX,example,reject;DOMAIN,a.example,reject;IP-CIDR,10.1.0.0/16,reject;MATCH,reject
GEOSITE,unknown,tunnel;GEOIP,private,direct;GEOIP,private,reject;DOMAIN-KEYWORD,test,direct;GEOIP,unknown,direct;GEOSITE,unknown,direct;DOMAIN-KEYWORD,test,tunnel;IP-CIDR,10.0.0.0/8,reject;DOMAIN-KEYWORD,test,reject;DOMAIN-SUFFIX,example,reject;DOMAIN-KEYWORD,test,direct;IP-CIDR,10.0.0.0/8,direct;DOMAIN-KEYWORD,test,reject;DOMAIN,a.example,direct
GEOSITE,unknown,tunnel;DOMAIN-KEYWORD,test,tunnel;GEOIP,unknown,direct;GEOIP,private,tunnel;IP-CIDR,10.1.0.0/16,direct
DOMAIN,a.example,tunnel;DOMAIN-SUFFIX,example,reject;GEOSITE,unknown,tunnel;IP-CIDR,10.1.0.0/16,direct;DOMAIN,a.example,reject;DOMAIN,a.example,reject;GEOSITE,unknown,direct;IP-CIDR,10.0.0.0/8,tunnel;DOMAIN-SUFFIX,example,reject;DOMAIN,a.example,tunnel;IP-CIDR,10.0.0.0/8,direct;MATCH,reject
DOMAIN-SUFFIX,example,tunnel;IP-CIDR,10.1.0.0/16,tunnel;IP-CIDR,10.1.0.0/16,direct;GEOSITE,unknown,reject;IP-CIDR,10.1.0.0/16,direct;MATCH,tunnel
IP-CIDR,10.1.0.0/16,reject;IP-CIDR,10.0.0.0/8,direct;IP-CIDR,10.1.0.0/16,direct;GEOSITE,unknown,reject;GEOSITE,unknown,tunnel;GEOSITE,unknown,reject;MATCH,tunnel`
