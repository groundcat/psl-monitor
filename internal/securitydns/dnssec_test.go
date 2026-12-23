package securitydns

import (
	"testing"

	"github.com/miekg/dns"
)

func TestValidationFailures(t *testing.T) {
	for _, tc := range []struct {
		code uint16
		want string
	}{{0, "unknown"}, {6, "bogus"}, {15, "unknown"}} {
		m := new(dns.Msg)
		m.Rcode = dns.RcodeServerFailure
		m.SetEdns0(1232, true)
		m.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_EDE{InfoCode: tc.code}}
		got := validate("example.com", func(uint16) *dns.Msg { return m })
		if got.Status != tc.want {
			t.Errorf("EDE %d: %+v", tc.code, got)
		}
	}
}
