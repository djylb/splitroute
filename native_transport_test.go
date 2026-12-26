//go:build darwin || windows

package splitroute_test

import (
	"context"
	"net"
	"net/netip"
	"os"
	"syscall"
	"testing"
	"time"

	"github.com/djylb/tunx"
	"github.com/djylb/tunx/routedrv"
)

func TestNativeTransportAdmission(t *testing.T) {
	t.Parallel()
	if os.Getenv("SPLITROUTE_PRIVILEGED_CI") != "1" {
		t.Skip("requires an elevated test host")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	const instanceMask = 1023
	instance := uint32(os.Getpid() & instanceMask)
	cfg := tunx.RouteConfig{Table: 0x445800 + instance*2, BlockTable: 0x445801 + instance*2,
		PriorityBase: 42000 + instance*16, Mark: tunx.Mark{Value: 1 << 28, Mask: 1 << 28}}
	release, _, err := routedrv.Claim(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	peer := netip.MustParseAddrPort("192.0.2.10:443")
	if opErr := routedrv.UpdatePolicy(cfg, tunx.RoutePolicy{TransportPeers: []netip.AddrPort{peer}}); opErr != nil {
		t.Fatal(opErr)
	}
	uplink, err := routedrv.TransportInterface(cfg, peer.Addr())
	if err != nil || uplink == 0 {
		t.Fatalf("transport index %d: %v", uplink, err)
	}
	lc := net.ListenConfig{Control: func(network, _ string, raw syscall.RawConn) error {
		return routedrv.BindSocket(cfg, network, uplink, raw)
	}}
	pc, err := lc.ListenPacket(ctx, "udp4", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	if err := pc.Close(); err != nil {
		t.Fatal(err)
	}
	if err := routedrv.UpdatePolicy(cfg, tunx.RoutePolicy{}); err != nil {
		t.Fatal(err)
	}
	t.Logf("claimed policy accepted peer before opening a socket bound to interface %d", uplink)
}
