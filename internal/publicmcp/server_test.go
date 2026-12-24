package publicmcp

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"psl-monitor/internal/store"
)

func fixture(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "monitor.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	_, err = st.W.Exec(`INSERT INTO targets(section,name,uname,suffix,tld,first_seen,note,acked_by,rdap_error) VALUES
 ('private','example.org','example.org','org','org',1,'secret','secret','secret'),
 ('icann','org','org','','org',1,'','','');
 INSERT INTO settings(key,value) VALUES('private','secret');`)
	if err != nil {
		t.Fatal(err)
	}
	st.AddEvent(0, 1, "acked", "", "secret", "secret")
	st.AddEvent(0, 1, "ns_accepted", "", "", "secret")
	st.AddEvent(0, 1, "dns_state", "missing", "ok", "ok")
	return st
}

func TestPublicData(t *testing.T) {
	st := fixture(t)
	for name := range catalog {
		p, err := (query{Dataset: name}).run(t.Context(), st.R)
		if err != nil {
			t.Errorf("%s: %v", name, err)
		}
		raw, _ := json.Marshal(p)
		if strings.Contains(string(raw), "secret") {
			t.Errorf("private fields exposed by %s", name)
		}
		if name == "events" && len(p.Rows) != 1 {
			t.Errorf("wrong events: %s", raw)
		}
	}
	for _, q := range []query{
		{Dataset: "users"}, {Dataset: "sessions"}, {Dataset: "settings"}, {Dataset: "run_logs"},
		{Dataset: "targets", Columns: []string{"note"}}, {Dataset: "targets", Sort: "acked_by"},
		{Dataset: "targets", GroupBy: "rdap_error"}, {Dataset: "targets", Filters: []filter{{"note", "contains", "x"}}},
		{Dataset: "runs", Columns: []string{"triggered_by"}}, {Dataset: "targets", Limit: 101},
	} {
		if _, err := q.run(t.Context(), st.R); err == nil {
			t.Errorf("accepted %+v", q)
		}
	}
	p, err := (query{Dataset: "targets", GroupBy: "section", Filters: []filter{{"active", "eq", "1"}}, Limit: 1}).run(t.Context(), st.R)
	if err != nil || p.Next == nil || *p.Next != 1 || len(p.Rows) != 1 || p.Rows[0]["count"] != int64(1) {
		t.Fatalf("group pagination: %+v %v", p, err)
	}
}

func TestProtocol(t *testing.T) {
	st := fixture(t)
	h := Handler(st.R, func(r *http.Request) string { return r.RemoteAddr })
	call := func(ip, msg string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", "http://localhost/mcp", strings.NewReader(msg))
		req.RemoteAddr = ip
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		req.Header.Set("MCP-Protocol-Version", "2025-06-18")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w
	}
	for _, tc := range []struct{ msg, want string }{
		{`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}`, `psl-monitor`},
		{`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`, `"readOnlyHint":true`},
		{`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"list_datasets","arguments":{}}}`, `dnssec_checks`},
		{`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"query_monitor","arguments":{"dataset":"targets","columns":["name"],"filters":[{"field":"section","op":"eq","value":"private"}]}}}`, `"name":"example.org"`},
		{`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"query_monitor","arguments":{"dataset":"users"}}}`, `"isError":true`},
	} {
		w := call("192.0.2.1", tc.msg)
		if w.Code != 200 || !strings.Contains(w.Body.String(), tc.want) {
			t.Errorf("expected %s, got %d %s", tc.want, w.Code, w.Body.String())
		}
	}
	ping := `{"jsonrpc":"2.0","id":1,"method":"ping"}`
	for i := 0; i < 10; i++ {
		call("192.0.2.2", ping)
	}
	if w := call("192.0.2.2", ping); w.Code != 429 || w.Header().Get("Retry-After") == "" {
		t.Fatal("missing rate limit")
	}
	if w := call("192.0.2.3", ping); w.Code != 200 {
		t.Fatal("unrelated client blocked")
	}
}
