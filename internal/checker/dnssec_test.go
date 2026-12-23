package checker

import (
	"context"
	"path/filepath"
	"testing"

	"psl-monitor/internal/psl"
	"psl-monitor/internal/securitydns"
	"psl-monitor/internal/store"
)

func TestDNSSECRegistrableTargets(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "dnssec.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	list, err := psl.ParseAny([]byte(`// ===BEGIN ICANN DOMAINS===
uk
co.uk
// ===END ICANN DOMAINS===
// ===BEGIN PRIVATE DOMAINS===
app.example.co.uk
*.cdn.example.co.uk
// ===END PRIVATE DOMAINS===`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.SyncList(ctx, list, nil, 0); err != nil {
		t.Fatal(err)
	}
	for _, status := range []string{"unchecked", "secure", "insecure"} {
		if status != "unchecked" {
			id, err := st.CreateRun(KindDNSSEC, "", "test", "")
			if err != nil {
				t.Fatal(err)
			}
			r := run{c: &Checker{Store: st}, rs: &runState{}, id: id}
			err = r.dnssecPhase(ctx, func(_ context.Context, name string) securitydns.DNSSEC {
				if name != "example.co.uk" {
					t.Errorf("unexpected lookup %q", name)
				}
				return securitydns.DNSSEC{Status: status, Resolver: "Google"}
			})
			if err != nil || r.rs.done.Load() != 1 {
				t.Fatalf("scan: %v, count %d", err, r.rs.done.Load())
			}
		}
		rows, err := st.DNSSECDomains(ctx)
		if err != nil || len(rows) != 1 || rows[0].Rules != 2 || rows[0].Status != status {
			t.Fatalf("%+v %v", rows, err)
		}
	}
	events, n := st.ListEvents(store.EventFilter{Type: "dnssec"})
	if n != 1 || events[0].From != "secure" || events[0].To != "insecure" {
		t.Fatalf("%+v", events)
	}
}
