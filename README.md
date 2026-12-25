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
- `Attach` connects a port with a logical route plan, DNS resolution, and
  packet hooks. Supply its authorized prefixes, local includes, and DNS
  suffixes in `Port.Claims`. Replace authorization with `SetClaims` and
  publish the host's declaration sequence with `Engine.SetOrder`.
  The exit carries the default routes. The policy owner also carries DNS
  listener addresses and the fake-IP pool route.
- `Port.OnResolve` supplies addresses, which are matched, mapped and routed.
  The optional `Port.OnExchange` answers questions for other records, such as MX,
  TXT and HTTPS, with whole DNS messages. Addresses and address hints are taken
  out of its answers. Without it these questions get an empty answer.
- A device with one attachment applies `Attachment.Plan` on each
  `Attachment.Watch` callback. The owner of a shared device uses
  `Engine.Watch` and applies a single `Engine.DevicePlan(ports...)`.
  `Plan.Routes` includes each prefix once. Report its verified generation
  to each participating attachment with `Ack` per family. Publish a zero
  generation when verification is withdrawn. Existing readback continues
  to cover unchanged routes as new plans arrive.
- For a shared device, `Engine.Select` chooses the attachment by longest
  prefix, then declaration order, with the exit as the default. A rule that
  names a port as `Decision.Exit` overrides claims: a matcher implementing
  `ExitPrefixer` lists its prefixes, which that port carries as
  `Plan.Bound` and wins ahead of other claims. Feed the packet to the
  selected attachment's `Outbound` hook.
- A fake address is bound when resolved. A rule's `Decision.Exit` selects
  the named port first. Otherwise the longest authorized suffix selects
  the port, with declaration order deciding ties and the exit
  handling names outside the authorized suffixes. A host with an existing
  suffix authority can supply `Config.OnDNSOwner` and its revocation
  signal. `Outbound` consumes translated packets for another port, and
  that port's `OnForward` sends them. For separate interfaces, `OnSource`
  selects a verified local address for the redirected packet. Apply the
  `Inbound` verdict too so replies translated for another ingress and
  replies to withdrawn flows are consumed. Removing a binding invalidates
  its cached addresses and flows.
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
