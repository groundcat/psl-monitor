package securitydns

import (
	"context"
	"net/http"
	"strings"

	"github.com/miekg/dns"
	"golang.org/x/time/rate"
)

// DNSSEC relies on the validating resolver's authenticated data bit over
// HTTPS. Never infer a validation failure from SERVFAIL alone.
type DNSSEC struct {
	Status, Resolver string
	DS, Keys         int
}

func NewValidator() func(context.Context, string) DNSSEC {
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	limits := []*rate.Limiter{rate.NewLimiter(5, 2), rate.NewLimiter(5, 2)}
	return func(ctx context.Context, name string) DNSSEC {
		var result DNSSEC
		for i, url := range controls {
			result = validate(name, func(typ uint16) *dns.Msg {
				if limits[i].Wait(ctx) != nil {
					return nil
				}
				return exchange(ctx, client, url, name, typ, true)
			})
			result.Resolver = []string{"Cloudflare", "Google"}[i]
			if result.Status != Unknown || ctx.Err() != nil {
				break
			}
		}
		return result
	}
}

func validate(name string, query func(uint16) *dns.Msg) DNSSEC {
	r := DNSSEC{Status: Unknown, DS: -1, Keys: -1}
	for _, typ := range []uint16{dns.TypeDS, dns.TypeDNSKEY, dns.TypeNS} {
		msg := query(typ)
		if msg == nil {
			return r
		}
		if msg.Rcode == dns.RcodeServerFailure {
			if opt := msg.IsEdns0(); opt != nil {
				for _, o := range opt.Option {
					// RFC 8914: DNSSEC Bogus through NSEC Missing.
					if e, ok := o.(*dns.EDNS0_EDE); ok && e.InfoCode >= 6 && e.InfoCode <= 12 {
						r.Status = "bogus"
					}
				}
			}
			return r
		}
		if msg.Rcode == dns.RcodeNameError {
			r.Status = "nxdomain"
			return r
		}
		if msg.Rcode != dns.RcodeSuccess {
			return r
		}
		count := 0
		for _, rr := range msg.Answer {
			if rr.Header().Rrtype == typ && strings.EqualFold(rr.Header().Name, dns.Fqdn(name)) {
				count++
			}
		}
		switch typ {
		case dns.TypeDS:
			r.DS = count
		case dns.TypeDNSKEY:
			r.Keys = count
			if count > 0 && msg.AuthenticatedData {
				r.Status = "secure"
				return r
			}
			if r.DS > 0 {
				return r
			}
		case dns.TypeNS:
			if count > 0 && !msg.AuthenticatedData {
				r.Status = "insecure"
			}
		}
	}
	return r
}
