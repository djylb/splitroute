package splitroute_test

import (
	"context"
	"fmt"
	"net/netip"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/djylb/lifecycle"
	"github.com/djylb/splitroute"
	"github.com/djylb/tunx/pkt"
)

func BenchmarkFakeIPForward(b *testing.B) {
	b.Run("steady", func(b *testing.B) { benchmarkForward(b, false) })
	b.Run("updates", func(b *testing.B) { benchmarkForward(b, true) })
}

func benchmarkForward(b *testing.B, updates bool) {
	b.Helper()
	engine, sc := startEngine(b, splitroute.Config{Policy: splitroute.Settings{
		DNS: splitroute.DNSFakeIP, Exit: exitPort, Rules: []string{matchTunnelRule},
	}})
	replies := make(chan []byte, 1)
	ingress := attachDispatchPort(b, engine, sc, splitroute.Port{
		Name: exitPort, OnInject: func(packet []byte) { replies <- packet },
	})

	// A separate owner per producer exercises concurrent forward loops on
	// one engine. Resolve and pin each flow before starting the timer.
	workers := make(chan func(), runtime.GOMAXPROCS(0))
	for i := range cap(workers) {
		workers <- forwardWorker(b, engine, sc, ingress, replies, i)
	}

	var wg sync.WaitGroup
	var changes chan struct{}
	if updates {
		// SetPolicy would retire the benchmark flows. Change an unrelated
		// route on the ingress so the owners keep their verified routes.
		changes = make(chan struct{})
		wg.Go(func() {
			claims := splitroute.Claims{Include: []netip.Prefix{pfx("203.0.113.0/24")}}
			var next splitroute.Claims
			for range changes {
				ingress.SetClaims(claims)
				claims, next = next, claims
			}
		})
	}
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		send := <-workers
		const packetsPerUpdate = 256
		for i := 0; pb.Next(); i++ {
			if updates && i%packetsPerUpdate == 0 {
				changes <- struct{}{}
			}
			send()
		}
	})
	if updates {
		close(changes)
		wg.Wait()
	}
}

func forwardWorker(b *testing.B, engine *splitroute.Engine, sc *lifecycle.Scope, ingress *splitroute.Attachment, replies <-chan []byte, i int) func() {
	b.Helper()
	name := fmt.Sprintf("owner%d.example", i)
	target := netip.MustParseAddrPort("192.0.2.20:443")
	delivered := make(chan struct{}, 1)
	attachDispatchPort(b, engine, sc, splitroute.Port{
		Name: name, Claims: splitroute.Claims{Suffix: []string{name}},
		OnResolve: func(context.Context, string, any) ([]netip.Addr, time.Duration, error) {
			return []netip.Addr{target.Addr()}, time.Minute, nil
		},
		OnForward: func([]byte, any) { delivered <- struct{}{} },
	})
	fake := resolveFakeIP(b, ingress, replies, name)
	src := netip.MustParseAddrPort("10.8.0.2:40000")
	template := tcp(src, netip.AddrPortFrom(fake, target.Port()))
	packet := make([]byte, len(template))
	copy(packet, template)
	ingress.Outbound(packet)
	<-delivered
	if f, valid := pkt.FlowOf(packet); !valid || f.Dst != target {
		b.Fatalf("translated packet = %+v", f)
	}
	// Outbound rewrites in place. Wait for OnForward on every iteration
	// so a full queue can never turn a drop into a completed operation.
	return func() {
		copy(packet, template)
		ingress.Outbound(packet)
		<-delivered
	}
}
