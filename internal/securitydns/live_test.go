package securitydns

import (
	"context"
	"os"
	"testing"
)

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
}
