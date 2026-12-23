package securitydns

import (
	"context"
	"github.com/miekg/dns"
	"testing"
)

func TestCheck(t *testing.T) {
	s := Scanner{query: func(_ context.Context, url, name string, typ uint16) string {
		if typ != dns.TypeA {
			return Blocked
		}
		switch url {
		case Providers[0].URL:
			if name != "example.com" {
				return Blocked
			}
		case Providers[1].URL:
			return Blocked // control fails too
		case Providers[2].URL:
			return Unknown
		}
		return Clean
	}}
	r := s.Check(context.Background(), "new.example")
	if r.Query != "A" || len(r.Verdicts) != 8 || r.Verdicts["Quad9"] != Blocked || r.Verdicts["ControlD"] != Unknown || r.Verdicts["Cloudflare"] != Unknown || r.Verdicts["SWITCH"] != Clean {
		t.Fatalf("%+v", r)
	}
	s.query = func(_ context.Context, url, name string, typ uint16) string {
		if url != controls[0] && url != controls[1] {
			t.Error("queried filter without a baseline")
		}
		return Blocked
	}
	if r := s.Check(context.Background(), "missing.example"); r.Query != Skipped || len(r.Verdicts) != 0 {
		t.Fatalf("%+v", r)
	}
}
