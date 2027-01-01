package splitroute_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"math"
	"net/netip"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/djylb/dnsx"
	"github.com/djylb/timeshim"
	"github.com/djylb/tunx/pkt"

	"github.com/djylb/splitroute"
)

const (
	typeMX    dnsx.Type = 15
	typeTXT   dnsx.Type = 16
	typeHTTPS dnsx.Type = 65
	typeANY   dnsx.Type = 255

	mailServer = "\x00\x0a\x04mail\x04corp\x07example\x00"
	mailName   = "db.corp.example"
	corpSuffix = "corp.example"
	egressPort = "egress"
	webName    = "www.example"
	largeName  = "large.example"
)

var errUnreachable = errors.New("unreachable")

// upstream answers with records of the question's name, and an address in the
// additional section.
func upstream(q []byte, records ...dnsx.Record) []byte {
	x, _, _ := dnsx.ParseQuery(q)
	for i := range records {
		records[i].Name, records[i].TTL = x.Name+".", time.Minute
	}
	b := dnsx.Reply(x, dnsx.RCodeOK, records)
	binary.BigEndian.PutUint16(b[10:], 1)
	return append(b, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 203, 0, 113, 80)
}

// answering is an exchange that always finds these records.
func answering(records ...dnsx.Record) splitroute.ExchangeFunc {
	return func(_ context.Context, q []byte, _ any) ([]byte, error) {
		return upstream(q, slices.Clone(records)...), nil
	}
}

// exchangeBed asks one port, the exit unless policy says otherwise.
type exchangeBed struct {
	clock *timeshim.Fake
	port  *splitroute.Attachment
	out   chan []byte
	asked int
	wait  time.Duration // passes before the answer is looked for
}

func newExchangeBed(t *testing.T, policy splitroute.Settings, claims splitroute.Claims, exchange splitroute.ExchangeFunc) *exchangeBed {
	t.Helper()
	b := &exchangeBed{out: make(chan []byte, 4), clock: timeshim.NewFake(time.Unix(1000, 0))}
	engine, sc := startEngine(t, splitroute.Config{Clock: b.clock, Policy: policy, OnGuard: new(fakeGuard).callback()})
	port := splitroute.Port{Name: exitPort, Claims: claims, OnInject: func(p []byte) { b.out <- p },
		OnResolve: func(context.Context, string, any) ([]netip.Addr, time.Duration, error) {
			return []netip.Addr{addr("203.0.113.7")}, time.Minute, nil
		}}
	if exchange != nil {
		port.OnExchange = func(ctx context.Context, q []byte, target any) ([]byte, error) {
			b.asked++
			return exchange(ctx, q, target)
		}
	}
	b.port = attachDispatchPort(t, engine, sc, port)
	return b
}

func (b *exchangeBed) ask(t *testing.T, name string, typ dnsx.Type) []byte {
	t.Helper()
	if packetVerdict(b.port.Outbound(query(name, typ))) != splitroute.Drop {
		t.Fatal("DNS query escaped")
	}
	synctest.Wait()
	b.clock.Advance(b.wait)
	synctest.Wait()
	select {
	case p := <-b.out:
		_, _, body, _ := pkt.UDPPayload(p)
		return body
	default:
		t.Fatal("no answer")
		return nil
	}
}

func parsed(t *testing.T, b []byte, name string, typ dnsx.Type) dnsx.Response {
	t.Helper()
	q := dnsQuery(name, typ)
	got, err := dnsx.ParseResponse(b, dnsx.Question{ID: binary.BigEndian.Uint16(q), Name: name, Type: typ})
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func TestExchange(t *testing.T) {
	t.Parallel()
	exit := splitroute.Settings{Exit: exitPort}
	mail := answering(dnsx.Record{Type: typeMX, Data: []byte(mailServer)})
	changed := func(change func([]byte)) splitroute.ExchangeFunc {
		return func(ctx context.Context, q []byte, target any) ([]byte, error) {
			b, err := mail(ctx, q, target)
			change(b)
			return b, err
		}
	}
	for _, c := range []struct {
		claims   splitroute.Claims
		exchange splitroute.ExchangeFunc
		name     string
		policy   splitroute.Settings
		answers  int
		asked    int
		typ      dnsx.Type
		code     dnsx.RCode
		late     bool // the time of a resolution passes
	}{
		{name: "through the exit", policy: exit, exchange: mail, typ: typeMX, answers: 1, asked: 1},
		{name: "none given", policy: exit, typ: typeMX},
		{name: "addresses are resolved", policy: exit, exchange: mail, typ: dnsx.TypeA, answers: 1},
		{name: "any", policy: exit, exchange: mail, typ: typeANY, code: dnsx.RCodeNotImp},
		{name: "rejected", policy: splitroute.Settings{Exit: exitPort, Rules: []string{rejectAll}}, exchange: mail, typ: typeMX, code: dnsx.RCodeNXDomain},
		{name: "claimed with fake addresses", policy: splitroute.Settings{DNS: splitroute.DNSFakeIP}, claims: splitroute.Claims{Suffix: []string{corpSuffix}},
			exchange: mail, typ: typeMX, answers: 1, asked: 1},
		{name: "no answer", policy: exit, typ: typeMX, code: dnsx.RCodeServFail, asked: 1,
			exchange: func(context.Context, []byte, any) ([]byte, error) { return nil, errUnreachable }},
		{name: "out of time", policy: exit, typ: typeMX, code: dnsx.RCodeServFail, asked: 1,
			exchange: func(ctx context.Context, _ []byte, _ any) ([]byte, error) { <-ctx.Done(); return nil, ctx.Err() }, late: true},
		{name: "refused", policy: exit, typ: typeMX, code: dnsx.RCodeRefused, asked: 1,
			exchange: func(context.Context, []byte, any) ([]byte, error) { return nil, splitroute.ErrRefused }},
		{name: "no such name", policy: exit, typ: typeMX, code: dnsx.RCodeNXDomain, asked: 1,
			exchange: func(_ context.Context, q []byte, _ any) ([]byte, error) {
				x, _, _ := dnsx.ParseQuery(q)
				return dnsx.Reply(x, dnsx.RCodeNXDomain, nil), nil
			}},
		{name: "wrong ID", policy: exit, typ: typeMX, code: dnsx.RCodeServFail, asked: 1, exchange: changed(func(b []byte) { b[0]++ })},
		{name: "wrong question", policy: exit, typ: typeMX, code: dnsx.RCodeServFail, asked: 1, exchange: changed(func(b []byte) { b[13]++ })},
		{name: "truncated", policy: exit, typ: typeMX, code: dnsx.RCodeServFail, asked: 1, exchange: changed(func(b []byte) { b[2] |= 2 })},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				b := newExchangeBed(t, c.policy, c.claims, c.exchange)
				if c.late {
					b.wait = time.Minute
				}
				raw := b.ask(t, mailName, c.typ)
				code := dnsx.RCode(raw[3] & 15)
				if code != c.code || int(binary.BigEndian.Uint16(raw[6:])) != c.answers || b.asked != c.asked || binary.BigEndian.Uint16(raw[10:]) != 0 {
					t.Fatalf("code %v, answer %x, asked %d", code, raw, b.asked)
				}
				if c.typ == typeMX && c.answers == 1 {
					if got := parsed(t, raw, mailName, c.typ); string(got.Answers[0].Data) != mailServer {
						t.Fatalf("answer %+v", got)
					}
				}
			})
		})
	}
}

func svcParam(key uint16, value ...byte) []byte {
	b := binary.BigEndian.AppendUint16(nil, key)
	return append(binary.BigEndian.AppendUint16(b, uint16(len(value)&math.MaxUint16)), value...)
}

func TestExchangeTakesOutAddressHints(t *testing.T) {
	t.Parallel()
	alpn, ech := svcParam(1, 2, 'h', '3'), svcParam(5, 1, 2, 3)
	hint4, hint6 := svcParam(4, 203, 0, 113, 80), svcParam(6, addr("2001:db8::80").AsSlice()...)
	head := []byte{0, 1, 3, 's', 'v', 'c', 0}
	for _, c := range []struct {
		name      string
		sent, got []byte
	}{
		{"service", slices.Concat(head, alpn, hint4, ech, hint6), slices.Concat(head, alpn, ech)},
		{"mandatory", slices.Concat(head, svcParam(0, 0, 1, 0, 4), alpn, hint4), slices.Concat(head, svcParam(0, 0, 1), alpn)},
		{"mandatory hints only", slices.Concat(head, svcParam(0, 0, 4, 0, 6), hint4, hint6), head},
		{"alias", []byte{0, 0, 3, 's', 'v', 'c', 0}, []byte{0, 0, 3, 's', 'v', 'c', 0}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				b := newExchangeBed(t, splitroute.Settings{Exit: exitPort}, splitroute.Claims{}, answering(
					dnsx.Record{Type: typeHTTPS, Data: c.sent}, dnsx.Record{Type: dnsx.TypeA, Data: []byte{203, 0, 113, 80}}))
				got := parsed(t, b.ask(t, webName, typeHTTPS), webName, typeHTTPS)
				if len(got.Answers) != 1 || !bytes.Equal(got.Answers[0].Data, c.got) {
					t.Fatalf("answers %x, want %x", got.Answers, c.got)
				}
			})
		})
	}
}

// Either family leads to the port; without one, or when it goes meanwhile,
// the answer is a failure and not an empty one.
func TestExchangeNeedsRoute(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name        string
		v4, v6, go4 bool
		code        dnsx.RCode
	}{
		{name: "IPv6 only", v6: true},
		{name: "none", code: dnsx.RCodeServFail},
		{name: "withdrawn meanwhile", v4: true, go4: true, code: dnsx.RCodeServFail},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				var b *exchangeBed
				b = newExchangeBed(t, splitroute.Settings{Exit: exitPort}, splitroute.Claims{}, func(_ context.Context, q []byte, _ any) ([]byte, error) {
					if c.go4 {
						b.port.Ack(splitroute.IPv4, splitroute.RouteReceipt{})
					}
					return upstream(q, dnsx.Record{Type: typeMX, Data: []byte(mailServer)}), nil
				})
				for family, on := range map[splitroute.Family]bool{splitroute.IPv4: c.v4, splitroute.IPv6: c.v6} {
					var receipt splitroute.RouteReceipt
					if on {
						receipt = splitroute.RouteReceipt{Generation: b.port.Plan().Generation, Ready: true}
					}
					b.port.Ack(family, receipt)
				}
				if raw := b.ask(t, "corp.example", typeMX); dnsx.RCode(raw[3]&15) != c.code {
					t.Fatalf("answer %x", raw)
				}
			})
		})
	}
}

func TestExchangeLargeAnswer(t *testing.T) {
	t.Parallel()
	text := bytes.Repeat(append([]byte{250}, bytes.Repeat([]byte{'x'}, 250)...), 8)
	exchange := answering(dnsx.Record{Type: typeTXT, Data: text})
	synctest.Test(t, func(t *testing.T) {
		b := newExchangeBed(t, splitroute.Settings{Exit: exitPort}, splitroute.Claims{}, exchange)
		if raw := b.ask(t, largeName, typeTXT); raw[2]&2 == 0 || len(raw) > 512 {
			t.Fatalf("%d bytes over UDP, flags %x", len(raw), raw[2])
		}
	})
	m, port, injected := newTCPDNSPort(t, splitroute.Config{
		Policy: splitroute.Settings{Exit: egressPort, DNS: splitroute.DNSReal, Rules: []string{"DOMAIN,blocked.example,reject"}}, OnGuard: new(fakeGuard).callback(),
	}, exchange)
	h := checkTCPRedirect(t, m, port, injected, netip.MustParseAddrPort("10.8.0.2:40000"), netip.MustParseAddrPort("203.0.113.1:53"))
	port.Ack(splitroute.IPv4, splitroute.RouteReceipt{Generation: port.Plan().Generation, Ready: true})
	raw, _ := h(dnsQuery(largeName, typeTXT))
	if got := parsed(t, raw, largeName, typeTXT); len(got.Answers) != 1 || !bytes.Equal(got.Answers[0].Data, text) {
		t.Fatalf("over TCP: %+v", got)
	}
}

func TestExchangeOwnerWithdrawal(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		engine, sc := startDispatchEngine(t, splitroute.Settings{Exit: exitPort, DNS: splitroute.DNSFakeIP, Rules: []string{matchTunnelRule}})
		ingress := attachDispatchPort(t, engine, sc, splitroute.Port{Name: exitPort, OnInject: func([]byte) {}})
		var lookup <-chan struct{}
		owner := attachDispatchPort(t, engine, sc, splitroute.Port{Name: firstPort, Claims: splitroute.Claims{Suffix: []string{corpSuffix}},
			OnExchange: func(ctx context.Context, _ []byte, _ any) ([]byte, error) {
				lookup = ctx.Done()
				<-ctx.Done()
				return nil, ctx.Err()
			}})
		ingress.Outbound(query(mailName, typeTXT))
		synctest.Wait()
		if lookup == nil {
			t.Fatal("exchange did not start")
		}
		owner.Close()
		synctest.Wait()
		select {
		case <-lookup:
		default:
			t.Fatal("exchange still running after owner withdrawal")
		}
	})
}
