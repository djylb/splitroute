//go:build windows && (amd64 || arm64)

package splitroute_test

import (
	"io"
	"net"
	"net/netip"
	"syscall"
	"testing"

	"github.com/djylb/tunx"
	"github.com/djylb/tunx/routedrv"
	"golang.org/x/sys/windows"
)

// Read back the socket's kernel setting without claiming routes or sending traffic.
func TestNativePhysicalTransportBinding(t *testing.T) {
	t.Parallel()
	// The admission test claims routes for a different peer and table.
	peer := netip.MustParseAddr("192.0.2.11")
	var expected uint32
	if err := windows.GetBestInterfaceEx(&windows.SockaddrInet4{Addr: peer.As4()}, &expected); err != nil {
		t.Skipf("requires an IPv4 route to %s: %v", peer, err)
	}
	row := windows.MibIfRow2{InterfaceIndex: expected}
	if err := windows.GetIfEntry2Ex(windows.MibIfTableNormal, &row); err != nil {
		t.Fatal(err)
	}
	const hardwareInterface = 1 // MIB_IF_ROW2.InterfaceAndOperStatusFlags.HardwareInterface
	if row.OperStatus != windows.IfOperStatusUp || row.InterfaceAndOperStatusFlags&hardwareInterface == 0 {
		t.Skipf("route to %s does not use an active physical interface (index %d)", peer, expected)
	}

	cfg := tunx.RouteConfig{Table: 0x446000, BlockTable: 0x446001, PriorityBase: 58384,
		Mark: tunx.Mark{Value: 1 << 28, Mask: 1 << 28}}
	index, err := routedrv.TransportInterface(cfg, peer)
	if err != nil || index != int(expected) {
		t.Fatalf("TransportInterface(%s) = %d, want physical index %d: %v", peer, index, expected, err)
	}

	for _, network := range []string{"udp4", "tcp4"} {
		t.Run(network, func(t *testing.T) {
			t.Parallel()
			checkPhysicalSocketBinding(t, cfg, network, index, peer, row)
		})
	}
}

func checkPhysicalSocketBinding(t *testing.T, cfg tunx.RouteConfig, network string, index int, peer netip.Addr, row windows.MibIfRow2) {
	t.Helper()
	lc := net.ListenConfig{Control: func(network, _ string, raw syscall.RawConn) error {
		return routedrv.BindSocket(cfg, network, index, raw)
	}}
	var sock io.Closer
	var err error
	if network == "udp4" {
		sock, err = lc.ListenPacket(t.Context(), network, "0.0.0.0:0")
	} else {
		sock, err = lc.Listen(t.Context(), network, "0.0.0.0:0")
	}
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sock.Close() }()
	socket, ok := sock.(syscall.Conn)
	if !ok {
		t.Fatalf("%T does not expose its socket", sock)
	}
	raw, err := socket.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	const ipUnicastIF = 31 // IP_UNICAST_IF in ws2ipdef.h
	var bound int
	var readErr error
	if err := raw.Control(func(fd uintptr) {
		bound, readErr = windows.GetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, ipUnicastIF)
	}); err != nil {
		t.Fatal(err)
	}
	if readErr != nil {
		t.Fatal(readErr)
	}
	if bound != index {
		t.Fatalf("IP_UNICAST_IF = %d, want %d", bound, index)
	}
	t.Logf("peer %s, physical interface %q index %d, IP_UNICAST_IF=%d",
		peer, windows.UTF16ToString(row.Alias[:]), index, bound)
}
