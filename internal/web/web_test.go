package web

import (
	"bytes"
	"context"
	"database/sql"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"psl-monitor/internal/analyze"
	"psl-monitor/internal/checker"
	"psl-monitor/internal/compliance"
	"psl-monitor/internal/config"
	"psl-monitor/internal/dnscheck"
	"psl-monitor/internal/psl"
	"psl-monitor/internal/rdap"
	"psl-monitor/internal/scheduler"
	"psl-monitor/internal/securitydns"
	"psl-monitor/internal/store"
)

// logCapture fails the test on any ERROR log (template render errors are logged, not returned).
type logCapture struct {
	t   *testing.T
	buf bytes.Buffer
}

func (l *logCapture) Write(p []byte) (int, error) {
	if bytes.Contains(p, []byte("level=ERROR")) {
		l.t.Errorf("error logged: %s", p)
	}
	return l.buf.Write(p)
}

func setup(t *testing.T) (*httptest.Server, *http.Client, *store.Store) {
	b, err := os.ReadFile("/tmp/opencode/psl.dat")
	if err != nil {
		t.Skip("no local PSL copy")
	}
	l, err := psl.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(t.TempDir(), "w.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	if _, err := st.SyncList(context.Background(), l, compliance.Embedded().MissingTXT, 0); err != nil {
		t.Fatal(err)
	}
	// seed state so every template branch has data
	tg, _ := st.GetTargetByName("private", "adobeaemcloud.com")
	tg.DNS = analyze.NSState{State: analyze.DNSChanged, ChangedDays: 5, LastStatus: "ok", Baseline: []string{"a.ns"}, Current: []string{"ns1.sedoparking.com"}, Previous: []string{"old.ns"}, Inconsistent: true}
	tg.ParkedNS = []string{"ns1.sedoparking.com"}
	tg.RDAP = analyze.RDAPInfo{Result: "found", Created: time.Now().Add(-100 * 24 * time.Hour), PrevCreated: time.Now().Add(-5000 * 24 * time.Hour), Expires: time.Now().Add(20 * 24 * time.Hour), Statuses: []string{"client hold"}, EverFound: true, CheckedAt: time.Now()}
	tg.Flags = analyze.Evaluate(analyze.Input{Section: "private", DNS: tg.DNS, RDAP: tg.RDAP, ParkedNS: tg.ParkedNS, TXT: analyze.TXTInfo{Checked: 3, Missing: []string{"x"}}, Grace: 5, Now: time.Now()})
	tg.Severity = analyze.MaxSeverity(tg.Flags)
	tg.FlagTypes = store.FlagTypeString(tg.Flags)
	tg.FlaggedSince = time.Now()
	runID, _ := st.CreateRun(checker.KindDNSPrivate, "", "manual", "test")
	st.Tx(context.Background(), func(tx *sql.Tx) error {
		store.SaveDNSTx(tx, tg)
		store.SaveRDAPTx(tx, tg)
		store.SaveFlagsTx(tx, tg)
		tx.Exec(`INSERT INTO run_results(run_id,target_id,dns_status,dns_state,ns,severity,flag_types) VALUES(?,?,?,?,?,?,?)`, runID, tg.ID, "ok", "changed", "ns1.sedoparking.com", tg.Severity, tg.FlagTypes)
		st.AddEventTx(tx, runID, tg.ID, "dns_state", "changing", "changed", "detail")
		tx.Exec(`UPDATE rules SET txt_status='valid', txt_prs='123' WHERE target_id=?`, tg.ID)
		return nil
	})
	// PR history fixtures: a GitHub PR that added the seeded target's rule, and an open PR
	st.SaveGHItems(context.Background(), []store.GHItem{
		{Number: 42, IsPR: true, Title: "Add adobeaemcloud.com", State: "merged", Author: "req-user", Created: time.Now().Add(-48 * time.Hour), Merged: time.Now().Add(-24 * time.Hour), MergedBy: "merger-user", Labels: []string{"✅ autopull"}, Updated: time.Now(), Mentions: []string{"adobeaemcloud.com"}},
		{Number: 43, IsPR: true, Title: "Add x.adobeaemcloud.com <script>", State: "open", Author: "@someone", Created: time.Now(), Updated: time.Now()},
	})
	hw, _ := st.NewHistoryWriter(context.Background())
	hw.Add(context.Background(), store.PSLCommit{Hash: "abcdef1234567890", TS: time.Now().Add(-24 * time.Hour), Author: "git-author", Subject: "Add adobeaemcloud.com (#42)", PR: 42},
		[]store.RuleChangeRow{{Rule: "adobeaemcloud.com", Name: "adobeaemcloud.com", Change: "added"}})
	hw.Add(context.Background(), store.PSLCommit{Hash: "0000old", TS: time.Now().AddDate(-15, 0, 0), Subject: "Bug 1 - old"}, nil)
	hw.Close()
	st.SaveSizes(context.Background(), map[string]store.CommitSize{"abcdef1234567890": {Total: 10603, ICANN: 6953, Private: 3650}, "0000old": {Total: 4290, ICANN: -1, Private: -1}})
	st.RefreshRuleOrigins(context.Background())
	st.SaveOpenPR(context.Background(), 43, "fedcba", "abcdef", "", []store.PRRule{{Rule: "x.adobeaemcloud.com", Name: "x.adobeaemcloud.com", Reg: "adobeaemcloud.com", Section: "private", Change: "added"}})
	if err := st.SaveSecurity(context.Background(), runID, "adobeaemcloud.com", securitydns.Result{Query: "NS", Verdicts: map[string]string{"Quad9": "blocked", "SWITCH": "blocked", "Cloudflare": "clean", "ControlD": "unknown"}}); err != nil {
		t.Fatal(err)
	}
	st.Log(runID, "info", "hello")
	st.Log(runID, "warn", "careful")
	st.FinishRun(runID, "ok", "summary", 1)
	run2, _ := st.CreateRun(checker.KindDNSPrivate, "", "schedule", "scheduler")
	st.FinishRun(run2, "ok", "summary", 1)

	log := slog.New(slog.NewTextHandler(&logCapture{t: t}, nil))
	pool, _ := dnscheck.NewPool(dnscheck.Options{Resolvers: []string{"127.0.0.1:1"}})
	ck := checker.New(st, pool, rdap.New(rdap.Options{}), analyze.NewParking(analyze.DefaultParkingNS, nil), compliance.Embedded(), checker.Config{Grace: 5, DNSWorkers: 1, RDAPWorkers: 1, TXTWorkers: 1, TargetTimeout: time.Second}, log)
	sch := scheduler.New(st, ck, config.Env{}.SMTP, "", log)
	srv := &Server{St: st, Ck: ck, Sch: sch, Log: log,
		ApplySettings:     func() error { return nil },
		RefreshExceptions: func(context.Context) (int, error) { return 0, nil },
		RefreshBootstrap:  func(context.Context) (int, error) { return 0, nil }}
	h, err := srv.Handler()
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(h)
	t.Cleanup(ts.Close)
	jar, _ := cookiejar.New(nil)
	cl := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return ts, cl, st
}

var csrfRe = regexp.MustCompile(`name="csrf" value="([^"]+)"`)

func TestPagesRender(t *testing.T) {
	ts, cl, st := setup(t)
	// first-run setup flow
	resp, _ := cl.Get(ts.URL + "/")
	if resp.StatusCode != 303 || !strings.HasSuffix(resp.Header.Get("Location"), "/setup") {
		t.Fatalf("expected redirect to setup, got %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	resp, _ = cl.PostForm(ts.URL+"/setup", url.Values{"username": {"admin"}, "password": {"pass-word-123"}, "password2": {"pass-word-123"}, "email": {"a@example.com"}})
	if resp.StatusCode != 303 {
		t.Fatalf("setup: %d", resp.StatusCode)
	}
	tg, _ := st.GetTargetByName("private", "adobeaemcloud.com")
	pages := []string{"/", "/?range=1y", "/?range=3y", "/?range=5y", "/?range=all", "/?range=bogus", "/targets", "/targets?flagged=1&unacked=1", "/targets?section=private&sort=expires&desc=1", "/targets?section=icann",
		"/search?q=edu&tld=pl&exp_within=90&created_within=365&ns=sedo&parked=1&inactive=1&minsev=2&per=50&page=2",
		"/target/" + itoa64(tg.ID), "/rules", "/rules?section=private&kind=wildcard&txt=valid&active=all", "/rules?keep=1", "/txt", "/txt?txt=valid", "/txt?keep=0&txt=", "/security-txt", "/security-txt?secreq=0&sec=", "/security-txt?sec=missing", "/rules?secreq=1", "/targets?sectxt=failing",
		"/prs", "/prs?q=adobe&section=private&origin=pr&label=%E2%9C%85+autopull&requestor=req&merger=merger&merged_within=30&touches=1&sort=requested&desc=1&per=50", "/prs?pr=42", "/prs?sort=pr", "/prs.csv", "/prs/open", "/pr/42", "/pr/43",
		"/events", "/events?type=dns_state&days=7", "/snapshots", "/snapshot/1", "/runs", "/runs?kind=dns_private", "/run/1", "/run/2", "/run/2/diff", "/run/2/diff?against=1",
		"/workers", "/workers.json", "/schedule", "/settings", "/users", "/account", "/help", "/targets.txt?flagged=1", "/targets.csv", "/report/preview", "/healthz"}
	for _, p := range pages {
		resp, err := cl.Get(ts.URL + p)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Errorf("%s: HTTP %d %s", p, resp.StatusCode, resp.Header.Get("Location"))
		}
		if strings.Contains(string(body), "ZgotmplZ") {
			t.Errorf("%s: unsafe template value", p)
		}
	}
	resp, _ = cl.Get(ts.URL + "/?range=all")
	db, _ := io.ReadAll(resp.Body)
	for _, want := range []string{`<svg class="chart"`, "10,603", "ICANN", "Private", `href="/?range=5y#psl-size"`, "net change per year",
		// colours as presentation attributes, so a stale stylesheet cannot black the chart out
		`class="hit"`, `fill="transparent"`, `class="line s-total"`, `fill="none" stroke="#0b57d0"`, `stroke="#1e7b34"`,
		`fill="#2e9e4f"`, `stroke="#c44d00"`} {
		if !strings.Contains(string(db), want) {
			t.Errorf("dashboard chart: missing %q", want)
		}
	}
	if !regexp.MustCompile(`<div class="grid">\s*<div class="box sizechart"`).Match(db) {
		t.Error("size chart is not the first card of the dashboard grid")
	}
	// versioned, long-cached stylesheet; unversioned URL must revalidate
	if m := regexp.MustCompile(`/static/style\.css\?v=[0-9a-f]{12}`).Find(db); m == nil {
		t.Error("stylesheet link is not versioned")
	} else if r, _ := cl.Get(ts.URL + string(m)); !strings.Contains(r.Header.Get("Cache-Control"), "immutable") {
		t.Errorf("versioned css cache-control: %q", r.Header.Get("Cache-Control"))
	}
	if r, _ := cl.Get(ts.URL + "/static/style.css"); r.Header.Get("Cache-Control") != "no-cache" {
		t.Errorf("unversioned css cache-control: %q", r.Header.Get("Cache-Control"))
	}
	resp, _ = cl.Get(ts.URL + "/prs?q=%3Dadobeaemcloud.com")
	pb, _ := io.ReadAll(resp.Body)
	for _, want := range []string{"/pr/42", "req-user", "merger-user", "✅ autopull"} {
		if !strings.Contains(string(pb), want) {
			t.Errorf("/prs: missing %q", want)
		}
	}
	resp, _ = cl.Get(ts.URL + "/pr/43")
	pb, _ = io.ReadAll(resp.Body)
	if !strings.Contains(string(pb), "x.adobeaemcloud.com") || !strings.Contains(string(pb), "#42") || strings.Contains(string(pb), "<script>") {
		t.Errorf("/pr/43: grid missing or unescaped")
	}
	if resp, _ := cl.Get(ts.URL + "/pr/999999"); resp.StatusCode != 404 {
		t.Errorf("/pr/999999: %d", resp.StatusCode)
	}
	// CSRF required
	resp, _ = cl.PostForm(ts.URL+"/target/"+itoa64(tg.ID)+"/note", url.Values{"note": {"x"}})
	if resp.StatusCode != 403 {
		t.Fatalf("missing CSRF should be rejected, got %d", resp.StatusCode)
	}
	resp, _ = cl.Get(ts.URL + "/account")
	body, _ := io.ReadAll(resp.Body)
	m := csrfRe.FindSubmatch(body)
	if m == nil {
		t.Fatal("no csrf token in page")
	}
	csrf := string(m[1])
	post := func(p string, v url.Values) *http.Response {
		v.Set("csrf", csrf)
		r, err := cl.PostForm(ts.URL+p, v)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	if r := post("/target/"+itoa64(tg.ID)+"/ack", url.Values{"note": {"seen"}, "accept_ns": {"1"}}); r.StatusCode != 303 || strings.Contains(r.Header.Get("Location"), "err=") {
		t.Fatalf("ack: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	tg2, _ := st.GetTargetByName("private", "adobeaemcloud.com")
	if tg2.DNS.State != analyze.DNSOK || tg2.DNS.Baseline[0] != "ns1.sedoparking.com" || tg2.AckedBy != "admin" {
		t.Fatalf("accept NS: %+v", tg2.DNS)
	}
	if r := post("/users", url.Values{"username": {"bob"}, "password": {"bob-password-1"}}); strings.Contains(r.Header.Get("Location"), "err=") {
		t.Fatalf("create user: %s", r.Header.Get("Location"))
	}
	if r := post("/schedule", url.Values{"sched.dnssec.interval": {"7d"}, "sched.security.interval": {"7d"}, "sched.dns_private.enabled": {"1"}, "sched.dns_private.interval": {"1d"}, "sched.dns_private.at": {"02:30"},
		"sched.dns_icann.interval": {"1w"}, "sched.txt.interval": {"7d"}, "sched.sectxt.interval": {"7d"}, "sched.prhist.interval": {"1h"}, "sched.rdap_private.interval": {"30d"}, "sched.rdap_icann.interval": {"90d"}, "sched.report.interval": {"7d"}}); strings.Contains(r.Header.Get("Location"), "err=") {
		t.Fatalf("schedule: %s", r.Header.Get("Location"))
	}
	if st.GetSetting("sched.dns_icann.enabled", "") != "0" || st.GetSetting("sched.dns_private.at", "") != "02:30" {
		t.Fatal("schedule not saved")
	}
	if r := post("/settings", url.Values{"grace_days": {"999"}}); !strings.Contains(r.Header.Get("Location"), "err=") {
		t.Fatal("invalid setting accepted")
	}
	if r := post("/settings", url.Values{"grace_days": {"6"}, "auto_rdap": {"1"}}); strings.Contains(r.Header.Get("Location"), "err=") {
		t.Fatalf("settings: %s", r.Header.Get("Location"))
	}
	if st.GetSetting("grace_days", "") != "6" {
		t.Fatal("setting not saved")
	}
	if r := post("/account", url.Values{"email": {"bad email"}}); !strings.Contains(r.Header.Get("Location"), "err=") {
		t.Fatal("bad email accepted")
	}
	if r := post("/target/"+itoa64(tg.ID)+"/note", url.Values{"note": {"secret-admin-note"}}); strings.Contains(r.Header.Get("Location"), "err=") {
		t.Fatalf("note: %s", r.Header.Get("Location"))
	}
	if r := post("/logout", url.Values{}); r.StatusCode != 303 {
		t.Fatal("logout")
	}

	// anonymous: read-only views are public, without admin data or controls
	anon := &http.Client{CheckRedirect: cl.CheckRedirect}
	publicPages := []string{"/dnssec", "/dnssec?status=unchecked&page=2", "/security", "/security?domain=adobeaemcloud.com", "/", "/targets", "/targets?section=private", "/search?q=adobe", "/security-txt", "/prs", "/prs/open", "/pr/43", "/prs.csv", "/target/" + itoa64(tg.ID), "/rules", "/txt",
		"/events", "/snapshots", "/runs", "/run/1", "/run/2/diff", "/workers.json", "/help", "/targets.csv", "/targets.txt"}
	for _, p := range publicPages {
		resp, err := anon.Get(ts.URL + p)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Errorf("anon %s: HTTP %d %s", p, resp.StatusCode, resp.Header.Get("Location"))
		}
		for _, leak := range []string{`name="csrf"`, "secret-admin-note", ">admin<", "/takenover", "/workers\"", "/settings\"", "/users\"", "careful"} {
			if strings.Contains(string(body), leak) {
				t.Errorf("anon %s: page contains %q", p, leak)
			}
		}
	}
	// The file scan can change independently of the cached DNS verdicts.
	if _, err := st.W.Exec(`UPDATE rules SET sec_required=1, sec_status='expired', sec_detail='expired on 2026-01-01' WHERE raw='adobeaemcloud.com'`); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		path string
		want bool
	}{
		{"/security?section=private&resolver=Quad9&status=review", true},
		{"/security?resolver=Cloudflare&result=clean", true},
		{"/security?resolver=ControlD&result=clean", false},
		{"/security?min=3", false},
		{"/security?domain=adobeaemcloud.com", true},
	} {
		res, err := anon.Get(ts.URL + test.path)
		if err != nil {
			t.Fatal(err)
		}
		data, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if res.StatusCode != 200 || strings.Contains(string(data), `href="https://github.com/publicsuffix/list/pull/42"`) != test.want || strings.Contains(string(data), "2/8") != test.want {
			t.Errorf("security result %s: expected fixture=%v", test.path, test.want)
		}
		if strings.Contains(string(data), `title="expired on 2026-01-01">expired</a>`) != test.want {
			t.Errorf("security.txt status on %s: expected fixture=%v", test.path, test.want)
		}
	}
	// notes must not be searchable anonymously
	resp, _ = anon.Get(ts.URL + "/targets?q=secret-admin-note")
	body, _ = io.ReadAll(resp.Body)
	if strings.Contains(string(body), "adobeaemcloud.com") {
		t.Error("anonymous search matched an admin note")
	}
	for _, p := range []string{"/takenover", "/workers", "/schedule", "/settings", "/users", "/account", "/report/preview"} {
		resp, _ := anon.Get(ts.URL + p)
		if resp.StatusCode != 303 || !strings.Contains(resp.Header.Get("Location"), "/login") {
			t.Errorf("anon GET %s should redirect to login, got %d", p, resp.StatusCode)
		}
	}
	for _, p := range []string{"/target/" + itoa64(tg.ID) + "/ack", "/target/" + itoa64(tg.ID) + "/note", "/target/" + itoa64(tg.ID) + "/recheck",
		"/targets/bulk", "/runs/start", "/run/1/cancel", "/schedule", "/settings", "/users", "/report/send", "/txt/refresh-exceptions"} {
		resp, _ := anon.PostForm(ts.URL+p, url.Values{"csrf": {csrf}, "note": {"x"}, "kind": {"sync"}})
		if resp.StatusCode != 303 || !strings.Contains(resp.Header.Get("Location"), "/login") {
			t.Errorf("anon POST %s should redirect to login, got %d", p, resp.StatusCode)
		}
	}
	if tg3, _ := st.GetTargetByName("private", "adobeaemcloud.com"); tg3.Note != "secret-admin-note" {
		t.Fatalf("anonymous write changed note: %q", tg3.Note)
	}
}

func TestTakenover(t *testing.T) {
	ts, cl, st := setup(t)
	resp, err := cl.PostForm(ts.URL+"/setup", url.Values{"username": {"admin"}, "password": {"pass-word-123"}, "password2": {"pass-word-123"}})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	exec := func(q string) {
		t.Helper()
		if _, err := st.W.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	// Identical dates should qualify a second-level suffix, but never a TLD.
	exec(`UPDATE rules SET origin_ts=unixepoch('2020-01-01'), origin_pr=0 WHERE section='icann' AND raw IN ('visa','com.ar')`)
	exec(`UPDATE targets SET rdap_result='found', rdap_created=unixepoch('2021-01-01') WHERE section='icann' AND name IN ('visa','com.ar')`)
	rows, err := st.TakeoverCandidates(context.Background(), "icann", "")
	if err != nil || len(rows) != 1 || rows[0].TargetName != "com.ar" {
		t.Fatalf("expected only com.ar, got %+v, err=%v", rows, err)
	}
	exec(`UPDATE rules SET origin_ts=unixepoch('2020-01-01') WHERE origin_pr=42`)
	exec(`UPDATE gh_items SET merged=unixepoch('2021-01-01') WHERE number=42`)
	exec(`UPDATE targets SET rdap_created=unixepoch('2021-01-01 20:00:00'),rdap_source='whois' WHERE name='adobeaemcloud.com'`)
	check := func(want bool) {
		t.Helper()
		res, err := cl.Get(ts.URL + "/takenover?section=private&q=adobe")
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		if res.StatusCode != 200 || !strings.Contains(string(b), `href="/takenover"`) {
			t.Fatal("missing admin page")
		}
		for _, value := range []string{"https://github.com/publicsuffix/list/pull/42", "req-user", "merger-user", "Add adobeaemcloud.com", "WHOIS fallback"} {
			if strings.Contains(string(b), value) != want {
				t.Fatalf("%q: expected presence %v", value, want)
			}
		}
	}
	check(false) // Same UTC day as merge, despite earlier origin.
	exec(`UPDATE targets SET rdap_created=unixepoch('2021-01-02') WHERE name='adobeaemcloud.com'`)
	check(true)
	exec(`UPDATE gh_items SET merged=0 WHERE number=42`)
	check(true) // Fall back to git.
	exec(`UPDATE targets SET rdap_result='not_found' WHERE name='adobeaemcloud.com'`)
	check(false) // Stale creation date from a vanished record.
	exec(`UPDATE targets SET rdap_result='found' WHERE name='adobeaemcloud.com'`)
	exec(`UPDATE rules SET origin_ts=0 WHERE origin_pr=42`)
	check(false)
}

func itoa64(n int64) string { return strconv.FormatInt(n, 10) }
