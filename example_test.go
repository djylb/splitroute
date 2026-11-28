package splitroute_test

import (
	"context"
	"fmt"
	"github.com/djylb/lifecycle"
	"time"

	"github.com/djylb/splitroute"
)

func ExampleCompile() {
	rules, err := splitroute.Compile(splitroute.RulesConfig{
		Rules: []string{"DOMAIN-SUFFIX,office.test,tunnel", "IP-CIDR,192.0.2.0/24,reject", "MATCH,direct"},
	})
	if err != nil {
		panic(err)
	}
	action, _ := rules.Name("build.office.test")
	fmt.Println(action, rules.Reject)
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
	if err := engine.Start(scope, splitroute.StartOptions{}); err != nil {
		panic(err)
	}
	port, err := engine.Attach(scope, splitroute.Port{Name: "device"})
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
