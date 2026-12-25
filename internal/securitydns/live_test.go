package securitydns

import (
	"context"
	"os"
	"testing"
)

func TestLiveDNSSEC(t *testing.T) {
	if os.Getenv("LIVE_SECURITY_DNS") == "" {
		t.Skip("set LIVE_SECURITY_DNS to probe DNSSEC validation")
	}
	check := NewValidator()
	for _, name := range []string{"cloudflare.com", "github.io", "dnssec-failed.org"} {
		r := check(context.Background(), name)
		t.Log(name, r)
		if name == "cloudflare.com" && r.Status != "secure" {
			t.Error("expected authenticated DNSKEY")
		}
	}
}

func TestLiveResolvers(t *testing.T) {
	if os.Getenv("LIVE_SECURITY_DNS") == "" {
		t.Skip("set LIVE_SECURITY_DNS to probe the resolver panel")
	}
	s := New()
	for _, name := range []string{"com", "github.io"} {
		r := s.Check(context.Background(), name)
		t.Log(name, r)
		if len(r.Verdicts) != len(Providers) {
			t.Errorf("no baseline for %s", name)
		}
	}
	// Provider test names exercise both NS and fallback address checks.
	for name, provider := range map[string]string{"isitblocked.org": "Quad9", "malware.testcategory.com": "Cloudflare"} {
		r := s.Check(t.Context(), name)
		t.Log(name, r)
		if r.Verdicts[provider] != Blocked {
			t.Errorf("expected %s to block its test name %s", provider, name)
		}
	}
}
