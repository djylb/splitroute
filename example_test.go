//nolint:wrapcheck // Plain errors keep the examples short.
package splitroute_test

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/djylb/lifecycle"

	"github.com/djylb/splitroute"
)

func openOffice(scope *lifecycle.Scope, resolve splitroute.ResolveFunc) (*splitroute.Attachment, error) {
	engine, err := splitroute.New(splitroute.Config{Policy: splitroute.Settings{
		DNS: splitroute.DNSReal,
		Rules: []string{
			"DOMAIN-SUFFIX,office.example,tunnel",
			"IP-CIDR,192.0.2.0/24,tunnel",
			matchDirectRule,
		},
	}})
	if err != nil {
		return nil, err
	}
	if err = engine.Start(scope, splitroute.StartOptions{}); err != nil {
		return nil, err
	}
	return engine.Attach(scope, splitroute.Port{
		Name:      officePort,
		OnResolve: resolve, // asks the DNS server behind the tunnel
		Claims: splitroute.Claims{
			Reach:  []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")},
			Suffix: []string{"office.example"},
		},
	})
}

// One tunnel serves the office network and its names.
func Example() {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	scope := lifecycle.New(ctx, lifecycle.CancelOnError())
	defer func() { scope.Close(nil); <-scope.Finished() }()
	port, err := openOffice(scope, func(context.Context, string) ([]netip.Addr, time.Duration, error) {
		return []netip.Addr{netip.MustParseAddr("192.0.2.10")}, time.Minute, nil
	})
	if err != nil {
		panic(err)
	}
	fmt.Println(slices.Contains(port.Plan().Routes(), netip.MustParsePrefix("192.0.2.0/24")))
	// Output: true
}

func ExampleCompile() {
	rules, err := splitroute.Compile(splitroute.RulesConfig{
		Rules: []string{"DOMAIN-SUFFIX,office.test,tunnel", "IP-CIDR,192.0.2.0/24,reject", matchDirectRule},
	})
	if err != nil {
		panic(err)
	}
	action, _ := rules.Name("build.office.test")
	fmt.Println(action, rules.Prefixes(splitroute.Reject))
	// Output: tunnel [192.0.2.0/24]
}

func ExampleEngine() {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	scope := lifecycle.New(ctx, lifecycle.CancelOnError())
	defer func() { scope.Close(nil); <-scope.Finished() }()
	engine, err := splitroute.New(splitroute.Config{Policy: splitroute.Settings{DNS: splitroute.DNSReal}})
	if err != nil {
		panic(err)
	}
	if opErr := engine.Start(scope, splitroute.StartOptions{}); opErr != nil {
		panic(opErr)
	}
	port, err := engine.Attach(scope, splitroute.Port{Name: devicePort})
	if err != nil {
		panic(err)
	}
	fmt.Println(port.Plan().Routes())
	port.Close()
	if err := engine.Close(); err != nil {
		panic(err)
	}
	fmt.Println(port.Plan().Active())
	// Output:
	// [198.18.0.1/32]
	// false
}

func ExampleAttachment_Watch() {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	scope := lifecycle.New(ctx, lifecycle.CancelOnError())
	defer func() { scope.Close(nil); <-scope.Finished() }()
	engine, err := splitroute.New(splitroute.Config{Policy: splitroute.Settings{DNS: splitroute.DNSReal}})
	if err != nil {
		panic(err)
	}
	if opErr := engine.Start(scope, splitroute.StartOptions{}); opErr != nil {
		panic(opErr)
	}
	port, err := engine.Attach(scope, splitroute.Port{Name: devicePort})
	if err != nil {
		panic(err)
	}
	// The example device installs and reads back IPv4 routes in memory.
	device := make(map[netip.Prefix]bool)
	watch, stop := context.WithCancel(ctx)
	defer stop()
	port.Watch(watch, func() {
		plan := port.Plan()
		clear(device)
		for _, route := range plan.Routes() {
			if route.Addr().Is4() {
				device[route] = true
			}
		}
		generation := plan.Generation
		for _, route := range plan.Routes() {
			if route.Addr().Is4() && !device[route] {
				generation = 0
			}
		}
		port.Ack(splitroute.IPv4, splitroute.RouteReceipt{Generation: generation})
		fmt.Println(device[netip.MustParsePrefix("198.18.0.1/32")])
		stop()
	})
	// Output: true
}

type exampleGuard struct{ block bool }

func (g *exampleGuard) SetBlock(opts splitroute.GuardOptions) error {
	g.block = opts.Block
	return nil
}

func (*exampleGuard) Close() error { return nil }

func ExampleEngine_SetEgress() {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	scope := lifecycle.New(ctx, lifecycle.CancelOnError())
	defer func() { scope.Close(nil); <-scope.Finished() }()
	guard := &exampleGuard{}
	engine, err := splitroute.New(splitroute.Config{OnGuard: func(opts splitroute.GuardOptions) (splitroute.Guard, error) {
		return guard, guard.SetBlock(opts)
	}})
	if err != nil {
		panic(err)
	}
	if opErr := engine.Start(scope, splitroute.StartOptions{}); opErr != nil {
		panic(opErr)
	}
	port, err := engine.Attach(scope, splitroute.Port{Name: officePort})
	if err != nil {
		panic(err)
	}
	choice := splitroute.Choice{Mode: splitroute.ChoiceUse, Port: officePort}
	if _, err := engine.SetEgress(splitroute.EgressOptions{Choice: choice}); err != nil {
		panic(err)
	}
	// A real device reports this only after installation and readback.
	port.Ack(splitroute.IPv4, splitroute.RouteReceipt{Generation: port.Plan().Generation})
	fmt.Println("block", guard.block)
	state := engine.Exits()
	fmt.Println(state.Use, state.State, state.KillSwitch)
	// Output:
	// block true
	// office up true
}

func ExampleParseDNSMode() {
	mode, err := splitroute.ParseDNSMode("fake-ip")
	fmt.Println(mode == splitroute.DNSFakeIP, err)
	// Output: true <nil>
}
