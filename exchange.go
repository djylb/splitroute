package splitroute

import (
	"context"
	"encoding/binary"
	"errors"
	"math"
	"slices"

	"github.com/djylb/dnsx"
	"github.com/djylb/timeshim"
)

// Service binding records (RFC 9460).
const (
	typeSVCB  dnsx.Type = 64
	typeHTTPS dnsx.Type = 65

	svcMandatory = 0
	svcIPv4Hint  = 4
	svcIPv6Hint  = 6

	svcKeyLen    = 2
	svcHeaderLen = 4 // a key and the length of its value
)

// answerExchanged answers a question for other records than addresses with
// what the port gets for it. version is the route generation of f.
func (a *Attachment) answerExchanged(parent context.Context, q []byte, x dnsx.Query, p dnsPolicy, f Family, version uint64, d Decision) dnsResponse {
	if version == 0 {
		return reply(x, dnsx.RCodeServFail, nil)
	}
	ctx, cancel := timeshim.WithTimeout(parent, a.m.clock, resolveTimeout)
	defer cancel()
	raw, err := a.end.OnExchange(ctx, q, d.Target)
	var got dnsx.Response
	if err = errors.Join(err, ctx.Err()); err == nil {
		got, err = dnsx.ParseResponse(raw, dnsx.Question{ID: x.ID, Name: x.Name, Type: x.Type})
	}
	select {
	case <-d.Done:
		return reply(x, dnsx.RCodeServFail, nil)
	case <-p.binding.done: // withdrawn meanwhile; nil without a binding
		return reply(x, dnsx.RCodeServFail, nil)
	default:
	}
	if a.routeGeneration(f) != version {
		return reply(x, dnsx.RCodeServFail, nil)
	}
	if err != nil {
		a.m.log.Debug("splitroute: exit-side exchange failed", "name", x.Name, "err", err)
		if errors.Is(err, ErrRefused) {
			return reply(x, dnsx.RCodeRefused, nil)
		}
		return reply(x, dnsx.RCodeServFail, nil)
	}
	records := slices.DeleteFunc(got.Answers, func(r dnsx.Record) bool { return r.Type == dnsx.TypeA || r.Type == dnsx.TypeAAAA })
	for i := range records {
		r := &records[i]
		r.TTL = clampTTL(r.TTL)
		if r.Type == typeSVCB || r.Type == typeHTTPS {
			r.Data = withoutAddressHints(r.Data)
		}
	}
	r := reply(x, got.RCode, records)
	r.owner, r.generation, r.family = a, version, f
	return r
}

// withoutAddressHints removes ipv4hint and ipv6hint, also from the mandatory
// keys, of the RDATA of a service binding, which the parser has validated.
func withoutAddressHints(data []byte) []byte {
	at := 2 // the priority
	for at < len(data) && data[at] != 0 {
		at += 1 + int(data[at])
	}
	at++
	if at > len(data) {
		return data
	}
	out := slices.Clone(data[:at])
	for len(data)-at >= svcHeaderLen {
		key, end := binary.BigEndian.Uint16(data[at:]), at+svcHeaderLen+int(binary.BigEndian.Uint16(data[at+svcKeyLen:]))
		if end > len(data) {
			break
		}
		value := data[at+svcHeaderLen : end]
		at = end
		switch key {
		case svcIPv4Hint, svcIPv6Hint:
			continue
		case svcMandatory:
			var keys []byte
			for pair := range slices.Chunk(value, svcKeyLen) {
				if len(pair) == svcKeyLen && pair[0] == 0 && (pair[1] == svcIPv4Hint || pair[1] == svcIPv6Hint) {
					continue
				}
				keys = append(keys, pair...)
			}
			if value = keys; len(value) == 0 {
				continue
			}
		}
		out = binary.BigEndian.AppendUint16(out, key)
		out = binary.BigEndian.AppendUint16(out, uint16(len(value)&math.MaxUint16))
		out = append(out, value...)
	}
	return out
}
