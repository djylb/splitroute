# splitroute

A device-independent routing engine for IP packets. The engine compiles
ordered domain and IP rules, intercepts UDP and TCP DNS, translates fake IPv4
addresses, and manages the policy for a selected egress. Real-address
DNS replies for tunneled destinations wait for route readback.

- `Compile` parses domain, CIDR, geodata and catch-all rules.
- `New`, `Start` and `SetPolicy` manage a policy over its lifetime.
- `Attach` connects a port with packet injection, remote resolution and
  live route readback. Apply the current `Plan` on every `Watch` callback.
  Return its exact generation from `OnReadback` only after verifying the
  installed routes and address family.
- `Config.OnListenTCP` opens an unmarked wildcard TCP listener. It must
  share the device's network namespace so its synthetic-peer route
  returns replies through the packet hook. The kernel manages TCP and the
  listener applies the same DNS policy as UDP.
- `SetEgress` selects a named device. The host supplies DNS capture and
  kill-switch operations through `OnGuard`.
- `SetTransportPeers` publishes physical-path exceptions with the route
  plan. Reconcile these exceptions with the guard before acknowledging a
  plan. Bind the transport and local DNS sockets to the physical path.
  Call `ReportLoop` if the platform observes the tunnel as the outgoing
  interface for a transport connection.

```go
rules, err := splitroute.Compile(splitroute.RulesConfig{
    Rules: []string{"DOMAIN-SUFFIX,office.test,tunnel", "MATCH,direct"},
})
if err != nil {
    return err
}
action, matched := rules.Name("build.office.test")
```

Run the complete example and packet-path tests with `go test -race ./...`.
Keep callbacks short and have resolver callbacks honor context
cancellation so detaching the device can promptly release its workers.
