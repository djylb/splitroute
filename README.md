# splitroute

A device-independent routing engine for IP packets. The engine compiles
ordered domain and IP rules, intercepts UDP and TCP DNS, translates fake IPv4
addresses, and manages the policy for a selected egress. Real-address
DNS replies for tunneled destinations wait for route readback.

- `Compile` parses domain, CIDR, geodata and catch-all rules.
- `New`, `Start` and `SetPolicy` manage a policy over its lifetime.
- Set `Settings.DNSListen` to the IP and port pairs that accept TCP and UDP
  DNS queries. An empty list selects port 53 on the first usable pool address.
  `Settings.DNSEndpoints()` returns the effective list. `Plan.DNS` lists each
  address once for device configuration. Check address availability on the
  host before applying the policy.
- `Attach` connects a port with packet injection, remote resolution and
  live route receipts. Apply the current `Plan` on each `Watch` callback.
  Use `Ack` to report its generation per family after device readback.
  Report a zero generation when withdrawing verification. An unselected
  port receives an empty plan with generation zero and removes its routes,
  unless a `Matcher` decision names it as `Exit`. That port then receives
  a projection: host routes for the bound names it resolved, or in fake-IP
  mode their fake addresses, which that port translates to the real ones. Install the
  projection apart from the selected port's routes, for example in a
  routing table of its own, and acknowledge it the same way. The DNS answer
  and the flows wait for that readback. Closing the port withdraws them.
  Existing readback continues to cover unchanged routes as new plans arrive.
- `Config.OnListenTCP` opens an unmarked wildcard TCP listener. It must
  share the device's network namespace so its synthetic-peer route
  returns replies through the packet hook. The kernel manages TCP and the
  listener applies the same DNS policy as UDP. Reserve the IPv6 peer address
  for this use or set `Settings.TCPSource6` to a dedicated address.
- `SetEgress` selects a named device with `ChoiceUse`, disables egress with
  `ChoiceOff`, or returns to policy with `ChoicePolicy`. Supply DNS capture
  and kill-switch operations through `OnGuard`. Use `OnClaim` to acquire
  exclusive ownership and recover stale rules from the same instance.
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
