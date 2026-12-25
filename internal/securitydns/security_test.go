package securitydns

import (
	"context"
	"net"
	"sync/atomic"
	"testing"

	"github.com/miekg/dns"
)

func addresses(ips ...string) *dns.Msg {
	m := new(dns.Msg)
	for _, ip := range ips {
		addr := net.ParseIP(ip)
		if addr.To4() != nil {
			m.Answer = append(m.Answer, &dns.A{Hdr: dns.RR_Header{Rrtype: dns.TypeA}, A: addr})
		} else {
			m.Answer = append(m.Answer, &dns.AAAA{Hdr: dns.RR_Header{Rrtype: dns.TypeAAAA}, AAAA: addr})
		}
	}
	return m
}

func TestCheck(t *testing.T) {
	s := Scanner{query: func(_ context.Context, url, name string, typ uint16) *dns.Msg {
		if typ != dns.TypeA {
			return new(dns.Msg)
		}
		switch url {
		case Providers[0].URL:
			if name != "example.com" {
				return &dns.Msg{MsgHdr: dns.MsgHdr{Rcode: dns.RcodeNameError}}
			}
		case Providers[1].URL:
			return addresses("0.0.0.0") // control fails too
		case Providers[2].URL:
			return nil
		}
		return addresses("192.0.2.3")
	}}
	r := s.Check(context.Background(), "new.example")
	if r.Query != "A" || len(r.Verdicts) != 8 || r.Verdicts["Quad9"] != Blocked || r.Verdicts["ControlD"] != Unknown || r.Verdicts["Cloudflare"] != Unknown || r.Verdicts["SWITCH"] != Clean {
		t.Fatalf("%+v", r)
	}
	s.query = func(_ context.Context, url, name string, typ uint16) *dns.Msg {
		if url != controls[0] && url != controls[1] {
			t.Error("queried filter without a baseline")
		}
		return new(dns.Msg)
	}
	if r := s.Check(context.Background(), "missing.example"); r.Query != Skipped || len(r.Verdicts) != 0 {
		t.Fatalf("%+v", r)
	}
}

func TestRedirectConfirmation(t *testing.T) {
	good := addresses("192.0.2.1")
	pair := addresses("99.83.179.4", "75.2.78.236")
	landing := addresses("192.0.2.4")
	landing.Answer = append(landing.Answer, &dns.CNAME{Target: "LandingPage.ph.rpz.switch.ch."})
	for _, tc := range []struct {
		name   string
		second *dns.Msg
		want   string
	}{
		{"different normal CDN answer", addresses("192.0.2.2"), Blocked},
		{"empty second baseline", new(dns.Msg), Unknown},
		{"failed second baseline", nil, Unknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var secondCalls, retries atomic.Int32
			s := Scanner{query: func(_ context.Context, url, name string, typ uint16) *dns.Msg {
				if typ != dns.TypeA {
					return new(dns.Msg)
				}
				if name == "example.com" {
					return good
				}
				switch url {
				case controls[1]:
					secondCalls.Add(1)
					return tc.second
				case Providers[0].URL:
					return pair // not CIRA
				case Providers[1].URL:
					if retries.Add(1) == 1 {
						return new(dns.Msg)
					}
				case Providers[4].URL:
					return pair
				case Providers[5].URL:
					return addresses("51.15.69.11")
				case Providers[6].URL:
					return landing
				case Providers[7].URL:
					return new(dns.Msg)
				}
				return good
			}}
			v := s.Check(t.Context(), "new.example").Verdicts
			if secondCalls.Load() != 1 || v["Quad9"] != Clean || v["ControlD"] != Unknown {
				t.Fatalf("baseline calls %d, verdicts %v", secondCalls.Load(), v)
			}
			for _, p := range Providers[4:] {
				if v[p.Name] != tc.want {
					t.Errorf("%s: %v", p.Name, v)
				}
			}
		})
	}
}

func TestRedirectScope(t *testing.T) {
	if !redirected("DNS4EU", addresses("2001:bc8:1640:3ffd:dc00:ff:fe4a:3ec9"), dns.TypeAAAA) || !redirected("SWITCH", addresses("2001:620:0:402a::2aa"), dns.TypeAAAA) {
		t.Fatal("missed IPv6 redirect")
	}
	if redirected("CIRA Canadian Shield", addresses("75.2.78.236"), dns.TypeA) || redirected("DNS4EU", addresses("51.15.69.11", "192.0.2.3"), dns.TypeA) {
		t.Fatal("partial match treated as redirect")
	}
	s := Scanner{query: func(_ context.Context, url, name string, typ uint16) *dns.Msg {
		if typ != dns.TypeA {
			return new(dns.Msg)
		}
		if url == controls[1] || url == Providers[5].URL {
			return addresses("51.15.69.11")
		}
		return addresses("192.0.2.1")
	}}
	if v := s.Check(t.Context(), "new.example").Verdicts["DNS4EU"]; v != Unknown {
		t.Fatalf("baseline also returned redirect: %s", v)
	}
}
