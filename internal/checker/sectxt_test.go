package checker

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"psl-monitor/internal/analyze"
	"psl-monitor/internal/compliance"
	"psl-monitor/internal/dnscheck"
	"psl-monitor/internal/psl"
	"psl-monitor/internal/rdap"
	"psl-monitor/internal/store"
)

func TestSecTxtPhase(t *testing.T) {
	b, err := os.ReadFile("/tmp/opencode/psl.dat")
	if err != nil {
		t.Skip("no local PSL copy")
	}
	// two new private rules (not in the pre-2026-12-06 baseline) next to the
	// existing ones, which are exempt
	src := strings.Replace(string(b), "// ===END PRIVATE DOMAINS===",
		"// Test : https://example.test\nsec-good.test\nsec-bad.test\n// ===END PRIVATE DOMAINS===", 1)
	l, err := psl.Parse([]byte(src))
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(t.TempDir(), "sec.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	if _, err := st.SyncList(ctx, l, nil, 0); err != nil {
		t.Fatal(err)
	}
	req, err := st.SecRequiredRules()
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, r := range req {
		names = append(names, r.Name)
		if compliance.SecTxtExempt(r.Raw) {
			t.Fatalf("%s is exempt but marked required", r.Raw)
		}
	}
	if !strings.Contains(","+strings.Join(names, ",")+",", ",sec-good.test,") || !strings.Contains(","+strings.Join(names, ",")+",", ",sec-bad.test,") {
		t.Fatalf("new rules not required: %v", names)
	}

	// one TLS server answers for every host; the Host header picks the reply
	var badStatus atomic.Int32
	badStatus.Store(404)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.Host, "sec-good.test") {
			w.Header().Set("Content-Type", "text/plain")
			io.WriteString(w, "Contact: mailto:security@sec-good.test\nExpires: 2099-01-01T00:00:00Z\n")
			return
		}
		w.WriteHeader(int(badStatus.Load()))
	}))
	defer srv.Close()
	addr := srv.Listener.Addr().String()
	orig := SecTxtClient
	SecTxtClient = func(timeout time.Duration) *http.Client {
		c := srv.Client()
		tr := c.Transport.(*http.Transport).Clone()
		tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		}
		tr.TLSClientConfig.InsecureSkipVerify = true
		c.Transport, c.Timeout = tr, timeout
		return c
	}
	defer func() { SecTxtClient = orig }()

	pool, _ := dnscheck.NewPool(dnscheck.Options{Resolvers: []string{"127.0.0.1:1"}})
	ck := New(st, pool, rdap.New(rdap.Options{}), analyze.NewParking(analyze.DefaultParkingNS, nil), compliance.Embedded(),
		Config{Grace: 5, SecTxtWorkers: 4, SecTxtTimeout: 5 * time.Second}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	only := func() []*store.Target {
		var ts []*store.Target
		for _, n := range []string{"sec-good.test", "sec-bad.test"} {
			tg, err := st.GetTargetByName("private", n)
			if err != nil {
				t.Fatal(n, err)
			}
			ts = append(ts, tg)
		}
		return ts
	}
	scan := func() {
		id, _ := st.CreateRun(KindSecTxt, "", "test", "test")
		r := &run{c: ck, id: id, rs: &runState{}, kind: KindSecTxt}
		r.rs.phase.Store("")
		if err := r.secTxtPhase(ctx, only(), false); err != nil {
			t.Fatal(err)
		}
	}
	scan()
	good, _ := st.GetTargetByName("private", "sec-good.test")
	bad, _ := st.GetTargetByName("private", "sec-bad.test")
	if good.SecFailing != 0 || strings.Contains(good.FlagTypes, analyze.FlagSecTxtMissing) {
		t.Fatalf("good: %d %s", good.SecFailing, good.FlagTypes)
	}
	if bad.SecFailing != 1 || !strings.Contains(bad.FlagTypes, ","+analyze.FlagSecTxtMissing+",") {
		t.Fatalf("bad: %d %s", bad.SecFailing, bad.FlagTypes)
	}
	rule := func(name string) store.Rule {
		rs := st.RulesForTarget(func() int64 { tg, _ := st.GetTargetByName("private", name); return tg.ID }())
		return rs[0]
	}
	if r := rule("sec-good.test"); r.SecStatus != "valid" || !strings.Contains(r.SecContacts, "security@sec-good.test") || r.SecExpires.Year() != 2099 {
		t.Fatalf("%+v", r)
	}
	if r := rule("sec-bad.test"); r.SecStatus != "missing" {
		t.Fatalf("%+v", r)
	}
	// a transient 503 keeps the last conclusive result and the flag
	badStatus.Store(503)
	scan()
	if r := rule("sec-bad.test"); r.SecStatus != "missing" {
		t.Fatalf("unknown overwrote missing: %+v", r)
	}
	// an exempt rule is never fetched and never flagged
	if tg, err := st.GetTargetByName("private", "github.io"); err != nil || tg.SecFailing != 0 {
		t.Fatalf("github.io: %v %+v", err, tg)
	}
}
