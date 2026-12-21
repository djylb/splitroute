package splitroute_test

import (
	"fmt"
	"testing"

	"github.com/djylb/splitroute"
)

func BenchmarkAuditSelect(b *testing.B) {
	for _, count := range []int{0, 32, 256} {
		b.Run(fmt.Sprintf("direct_prefixes_%d", count), func(b *testing.B) {
			rules := make([]string, 0, 1+count)
			rules = append(rules, "IP-CIDR,198.51.100.0/24,tunnel")
			for i := range count {
				rules = append(rules, fmt.Sprintf("IP-CIDR,192.0.%d.0/24,direct", i))
			}
			engine, scope := startEngine(b, splitroute.Config{Policy: splitroute.Settings{Rules: rules}})
			port := attachDispatchPort(b, engine, scope, splitroute.Port{Name: "policy"})
			dst := addr("198.51.100.1")
			b.ReportAllocs()
			b.ResetTimer()
			for b.Loop() {
				if engine.Select(dst, port) != port {
					b.Fatal("route not selected")
				}
			}
		})
	}
}
