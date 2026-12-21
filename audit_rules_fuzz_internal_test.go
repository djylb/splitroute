package splitroute

import (
	"fmt"
	"net/netip"
	"testing"
)

// Generate only valid IPv4 routing configurations. The reference checks the
// two ordered declarations directly, independently of route projection.
func FuzzAuditRouteProjection(f *testing.F) {
	f.Add(uint8(7), uint8(9), true, true)
	f.Add(uint8(7), uint8(9), false, false)
	f.Fuzz(func(t *testing.T, second, third uint8, narrowFirst, narrowTunnel bool) {
		broad := netip.PrefixFrom(netip.AddrFrom4([4]byte{10, second, 0, 0}), 16)
		narrow := netip.PrefixFrom(netip.AddrFrom4([4]byte{10, second, third, 0}), 24)
		prefixes := []netip.Prefix{narrow, broad}
		actions := []Action{Direct, Tunnel}
		if narrowTunnel {
			actions = []Action{Tunnel, Direct}
		}
		if !narrowFirst {
			prefixes[0], prefixes[1] = prefixes[1], prefixes[0]
			actions[0], actions[1] = actions[1], actions[0]
		}
		texts := make([]string, 2)
		for i := range texts {
			texts[i] = fmt.Sprintf("IP-CIDR,%s,%s", prefixes[i], actions[i])
		}
		engine, err := New(Config{Policy: Settings{Rules: texts}})
		if err != nil {
			t.Fatal(err)
		}
		for _, dst := range []netip.Addr{narrow.Addr().Next(), netip.AddrFrom4([4]byte{10, second, third ^ 1, 1})} {
			wantDirect := false
			for i, prefix := range prefixes {
				if prefix.Contains(dst) {
					wantDirect = actions[i] == Direct
					break
				}
			}
			if got := engine.isExcludedLocked(dst); got != wantDirect {
				t.Fatalf("routing projection differs from declaration order: direct=%v, want %v", got, wantDirect)
			}
		}
	})
}
