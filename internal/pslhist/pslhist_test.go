package pslhist

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"psl-monitor/internal/psl"
	"psl-monitor/internal/store"
)

func TestParseRefs(t *testing.T) {
	for subj, want := range map[string][2]int{
		"Add ctfd.io (#3766)":                                  {3766, 0},
		"Merge pull request #12 from foo/bar":                  {12, 0},
		"Bug 863169 - Add GitHub Pages to PSL. r=gerv.":        {0, 863169},
		"update effective tld data file for gecko 1.9. b=4036": {0, 0},
		"Mention #12 in the middle":                            {0, 0},
	} {
		if pr, bug := ParseRefs(subj); pr != want[0] || bug != want[1] {
			t.Errorf("%q: got %d/%d", subj, pr, bug)
		}
	}
}

func TestParseHistoryNetChanges(t *testing.T) {
	log := commitMarker + "aaa 1700000000\tAlice\tAdd foo (#1)\n" +
		"diff --git a/public_suffix_list.dat b/public_suffix_list.dat\n--- a/public_suffix_list.dat\n+++ b/public_suffix_list.dat\n" +
		"@@ -1,0 +2,3 @@\n+// Foo : https://foo.example\n+foo.example\n+*.Bar.example  // trailing comment\n" +
		commitMarker + "bbb 1700000100\tBob\tSort (#2)\n" +
		"@@ -2 +5 @@\n-foo.example\n+foo.example\n-gone.example\n"
	var got []string
	n, err := ParseHistory(strings.NewReader(log), func(c *Commit, ch []RuleChange) error {
		for _, x := range ch {
			got = append(got, c.Hash+":"+x.Change+":"+x.Rule)
		}
		return nil
	})
	if err != nil || n != 2 {
		t.Fatal(n, err)
	}
	want := "aaa:added:foo.example aaa:added:*.bar.example bbb:moved:foo.example bbb:removed:gone.example"
	if strings.Join(got, " ") != want {
		t.Fatalf("got  %s\nwant %s", strings.Join(got, " "), want)
	}
}

func TestMentions(t *testing.T) {
	body := "Add `Foo.Example.com` and *.bar.co.uk\n<!-- template: example.org, hidden.test -->\nSee https://github.com/publicsuffix/list/pull/1 and README.md, mail me@corp.test"
	got := strings.Join(Mentions(body), ",")
	if got != "foo.example.com,bar.co.uk" {
		t.Fatalf("got %s", got)
	}
}

// gitRepo builds an upstream repository with a small PSL history.
func gitRepo(t *testing.T) string {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	dir := t.TempDir()
	run := func(args ...string) {
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1",
			"GIT_AUTHOR_NAME=Alice", "GIT_AUTHOR_EMAIL=a@x", "GIT_COMMITTER_NAME=GitHub", "GIT_COMMITTER_EMAIL=g@x")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	write := func(body string) {
		os.WriteFile(filepath.Join(dir, "public_suffix_list.dat"), []byte(body), 0o644)
	}
	icann := "// ===BEGIN ICANN DOMAINS===\nexample\nco.example\n// ===END ICANN DOMAINS===\n"
	run("init", "-q", "-b", "main")
	write(icann + "// ===BEGIN PRIVATE DOMAINS===\n// ===END PRIVATE DOMAINS===\n")
	run("add", ".")
	run("commit", "-q", "-m", "Bug 123456 - initial list")
	write(icann + "// ===BEGIN PRIVATE DOMAINS===\n\n// Foo : https://foo.example\n// Submitted by Foo <sec@foo.example>\nfoo.example\n// ===END PRIVATE DOMAINS===\n")
	run("commit", "-q", "-am", "Add foo.example (#10)")
	// an open PR on another branch, published as refs/pull/11/head
	run("checkout", "-q", "-b", "pr11")
	write(icann + "// ===BEGIN PRIVATE DOMAINS===\n// Foo : https://foo.example\nfoo.example\napp.foo.example\n// Bar\n*.bar.co.example\n// ===END PRIVATE DOMAINS===\n")
	run("commit", "-q", "-am", "Add app.foo.example")
	run("update-ref", "refs/pull/11/head", "HEAD")
	run("checkout", "-q", "main")
	return dir
}

func TestSyncEndToEnd(t *testing.T) {
	up := gitRepo(t)
	st, err := store.Open(filepath.Join(t.TempDir(), "h.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	b, _ := exec.Command("git", "-C", up, "show", "main:public_suffix_list.dat").Output()
	l, err := psl.ParseAny(b)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.SyncList(ctx, l, nil, 0); err != nil {
		t.Fatal(err)
	}

	var pullsCalls atomic.Int32
	gh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/repos/o/r/pulls/10" {
			pullsCalls.Add(1)
			w.Header().Set("X-RateLimit-Remaining", "50")
			json.NewEncoder(w).Encode(map[string]any{"number": 10, "merged_by": map[string]string{"login": "simon-friedberger"}})
			return
		}
		if r.URL.Path != "/repos/o/r/issues" {
			http.NotFound(w, r)
			return
		}
		now := time.Now().UTC().Format(time.RFC3339)
		json.NewEncoder(w).Encode([]map[string]any{
			{"number": 11, "title": "Add app.foo.example", "state": "open", "body": "Adds app.foo.example", "created_at": now, "updated_at": now,
				"user": map[string]string{"login": "carol"}, "labels": []map[string]string{{"name": "waiting-followup"}}, "pull_request": map[string]any{"merged_at": nil}},
			{"number": 10, "title": "Add foo.example", "state": "closed", "body": "<!-- example.org --> foo.example", "created_at": "2024-01-01T00:00:00Z", "updated_at": now,
				"closed_at": "2024-01-02T00:00:00Z", "user": map[string]string{"login": "alice"}, "labels": []map[string]string{{"name": "✅ autopull"}},
				"pull_request": map[string]any{"merged_at": "2024-01-02T00:00:00Z"}},
			{"number": 5, "title": "Is foo.example legit?", "state": "closed", "body": "", "created_at": "2023-01-01T00:00:00Z", "updated_at": now,
				"user": map[string]string{"login": "dave"}, "labels": []any{}},
		})
	}))
	defer gh.Close()

	s := &Syncer{St: st, Repo: &Repo{Dir: filepath.Join(t.TempDir(), "mirror.git"), URL: up}, GH: &GitHub{Owner: "o", Repo: "r", API: gh.URL}}
	res, err := s.Run(ctx, false)
	if err != nil {
		t.Fatal(err)
	}
	if res.Commits != 2 || res.GHItems != 3 || res.OpenPRs != 1 || res.Analyzed != 1 {
		t.Fatalf("%+v", res)
	}
	rows, total, err := st.SearchPRRows(store.PRFilter{Q: "=foo.example"})
	if err != nil || total != 1 {
		t.Fatal(total, err)
	}
	r := rows[0]
	if r.OriginPR != 10 || r.Requestor != "alice" || r.Merged.IsZero() || r.Labels[0] != "✅ autopull" || r.Entity != "Foo" ||
		r.MergedBy != "simon-friedberger" || !r.MergerChecked {
		t.Fatalf("%+v", r)
	}
	if rows, _, _ := st.SearchPRRows(store.PRFilter{Q: "=co.example"}); rows[0].OriginBug != 123456 || rows[0].OriginPR != 0 {
		t.Fatalf("bugzilla origin: %+v", rows[0])
	}
	if _, n, _ := st.SearchPRRows(store.PRFilter{Label: "✅ autopull"}); n != 1 {
		t.Fatalf("label filter: %d", n)
	}
	// open PR 11 requests app.foo.example and *.bar.co.example
	req := st.RequestedRules(11)
	if len(req) != 2 || req[0].Rule != "*.bar.co.example" || req[1].Rule != "app.foo.example" || req[1].Reg != "foo.example" || req[1].Change != ChangeAdded {
		t.Fatalf("requested: %+v", req)
	}
	ms := st.Matches("app.foo.example", "foo.example", 11, 0)
	nums := map[int]bool{}
	for _, m := range ms {
		nums[m.Number] = true
	}
	if !nums[10] || !nums[5] || nums[11] {
		t.Fatalf("matches: %+v", ms)
	}
	// list sizes are cached per commit: 2 rules, then 3
	series := st.SizeSeries("year", time.Time{}, time.Now())
	if len(series) != 1 || series[0].Total != 3 || series[0].ICANN != 2 || series[0].Private != 1 || series[0].Commits != 2 {
		t.Fatalf("sizes: %+v", series)
	}
	if len(st.UnsizedCommits()) != 0 {
		t.Fatal("unsized commits left")
	}
	// second run: nothing new, PR head unchanged
	res, err = s.Run(ctx, false)
	if err != nil || res.Commits != 0 || res.Analyzed != 0 {
		t.Fatalf("incremental: %+v %v", res, err)
	}
	// the merger is looked up once; re-listing the PR without a merger
	// (REST issues API) must not erase it
	if pullsCalls.Load() != 1 {
		t.Fatalf("merger looked up %d times", pullsCalls.Load())
	}
	if rows, _, _ := st.SearchPRRows(store.PRFilter{Q: "=foo.example"}); rows[0].MergedBy != "simon-friedberger" {
		t.Fatalf("merger lost: %+v", rows[0])
	}
	if _, n, _ := st.SearchPRRows(store.PRFilter{MergedBy: "simon"}); n != 1 {
		t.Fatalf("merger filter: %d", n)
	}
}

func TestCountEntries(t *testing.T) {
	old := "// comment\n\ncom\nnet\n*.jp\n!city.kobe.jp\ncom  // dup\n"
	if z := CountEntries([]byte(old)); z.Total != 4 || z.Split {
		t.Fatalf("unsplit: %+v", z)
	}
	split := "// header\nignored.example\n// ===BEGIN ICANN DOMAINS===\ncom\n\n// x\nnet\n// ===END ICANN DOMAINS===\n" +
		"// ===BEGIN PRIVATE DOMAINS===\n// Foo\nfoo.example\n*.bar.example\n// ===END PRIVATE DOMAINS===\n"
	if z := CountEntries([]byte(split)); z.Total != 4 || z.ICANN != 2 || z.Private != 2 || !z.Split {
		t.Fatalf("split: %+v", z)
	}
}
