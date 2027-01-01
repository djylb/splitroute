# splitroute

**Decides for a VPN or tunnel program which traffic goes into the tunnel and which stays outside, by domain name or address.**

"Only `*.office.example` through the VPN" sounds simple, but packets carry addresses, not names. To route by name, a program has to see the DNS answer, and the route has to be there before the first connection. splitroute does this part between the packet device and the tunnel.

Use it when:

- your VPN client should tunnel some domains or networks and leave the rest on the normal connection;
- several tunnels are open at once and each serves its own domains and prefixes;
- all traffic goes through one exit, a few names excepted, and nothing may leak if the exit fails.

It is not a VPN and not a device driver: you bring the device, the tunnel and the code that installs routes ([tunx](https://github.com/djylb/tunx) has devices and routes). If a fixed list of prefixes is enough, plain routes do it without an engine in the packet path.

What sets it apart from adding routes for resolved names:

- An answer that needs a route is held until you confirm that the route is installed, so the first connection does not miss the tunnel.
- With fake addresses, two names on the same server address can take different ways.
- Real addresses can be shared when the names agree on action and destination. Conflicting rules are reported as `SharedAddressConflict` in `RuleStatus().Skipped`. A transport-dependent decision is checked for the packet's port and protocol. The engine caches eight results per conditional address and invalidates them when its names or policy change.
- `Config.MaxHostRoutes` limits the total number of live real name/address associations (default 65,536, ten minutes per association). Any address can use the entire budget. At capacity, direct answers and protected answers matching a known unconditional decision still work. An unverifiable protected answer omits that address and reports `HostNameLimit`.
- It catches DNS over UDP and TCP in the packets themselves and applies the same rules to both.
- It opens no device and touches no system setting, so all of it can be tested without privileges.

```sh
go get github.com/djylb/splitroute
```

Requires Go 1.27.3.

## Example

An engine with three rules and one tunnel, which is allowed to serve the office network and its names:

```go
scope := lifecycle.New(ctx, lifecycle.CancelOnError())
engine, err := splitroute.New(splitroute.Config{Policy: splitroute.Settings{
	DNS: splitroute.DNSReal,
	Rules: []string{
		"DOMAIN-SUFFIX,office.example,tunnel",
		"IP-CIDR,192.0.2.0/24,tunnel",
		"MATCH,direct",
	},
}})
if err != nil {
	panic(err)
}
if err = engine.Start(scope, splitroute.StartOptions{}); err != nil {
	panic(err)
}
port, err := engine.Attach(scope, splitroute.Port{
	Name:      "office",
	OnResolve: resolve, // asks the DNS server behind the tunnel
	Claims: splitroute.Claims{
		Reach:  []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")},
		Suffix: []string{"office.example"},
	},
})
if err != nil {
	panic(err)
}
fmt.Println(slices.Contains(port.Plan().Routes(), netip.MustParsePrefix("192.0.2.0/24"))) // true
```

Then connect the attachment to your device:

1. In the callback of `Watch`, install the routes of `Plan()`, read them back and report the result with `Ack`.
2. Give every packet from the device to `Outbound`, and every packet for the device to `Inbound`. Send it on only if the verdict is `Pass`, honoring the optional target returned by `Outbound`.

The [package documentation](https://pkg.go.dev/github.com/djylb/splitroute) goes through this in detail, also for several tunnels on one device.

## Good to know

- Rules are tried in order, the first match wins. A tunnel that is not the exit gets only what its `Claims` allow, or what a rule assigns to it by name.
- Exclude the connections of the tunnel itself: bind them to the physical interface and name their peers with `SetTransportPeers`. Otherwise the tunnel runs into itself.
- Acknowledge only what you have read back. Generation zero says that the routes are gone.
- Callbacks have to return soon, and resolvers must honor their context.
- The kill switch works through the guard that you supply with `OnGuard`; without one there is none.

See the [API reference](https://pkg.go.dev/github.com/djylb/splitroute) for the rest.

## License

[Apache-2.0](LICENSE)
