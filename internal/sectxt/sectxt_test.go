package sectxt

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

var now = time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)

func TestParse(t *testing.T) {
	p := Parse("# comment\r\nContact: mailto:security@example.com\r\nContact: https://example.com/sec\r\nExpires: 2027-06-01T00:00:00.000Z\r\nPolicy: https://x\r\n")
	if len(p.Contacts) != 2 || p.Expires.Year() != 2027 {
		t.Fatalf("%+v", p)
	}
	signed := "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\nContact: mailto:a@b.c\nExpires: 2027-01-01T00:00:00Z\n-----BEGIN PGP SIGNATURE-----\nContact: mailto:not-a-field\n-----END PGP SIGNATURE-----\n"
	p = Parse(signed)
	if len(p.Contacts) != 1 || p.Contacts[0] != "mailto:a@b.c" || p.Expires.IsZero() {
		t.Fatalf("%+v", p)
	}
}

func TestCheck(t *testing.T) {
	mux := http.NewServeMux()
	serve := func(path, ct, body string) {
		mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", ct)
			w.Write([]byte(body))
		})
	}
	serve("/valid", "text/plain; charset=utf-8", "Contact: mailto:s@example.com\nExpires: 2027-12-01T00:00:00Z\n")
	serve("/expired", "text/plain", "Contact: mailto:s@example.com\nExpires: 2026-01-01T00:00:00Z\n")
	serve("/nocontact", "text/plain", "Expires: 2027-12-01T00:00:00Z\n")
	serve("/noexpires", "text/plain", "Contact: mailto:s@example.com\n")
	serve("/html", "text/html", "<html>Contact: x</html>")
	serve("/noct", "", "Contact: mailto:s@example.com\nExpires: 2027-12-01T00:00:00Z\n")
	serve("/dateonly", "text/plain", "Contact: mailto:s@example.com\nExpires: 2027-12-01\n")
	mux.HandleFunc("/gone", func(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) })
	mux.HandleFunc("/busy", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(503) })
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()
	hc := srv.Client()
	for path, want := range map[string]string{"/valid": StatusValid, "/expired": StatusExpired, "/nocontact": StatusInvalid,
		"/noexpires": StatusInvalid, "/html": StatusInvalid, "/noct": StatusInvalid, "/dateonly": StatusInvalid, "/gone": StatusMissing, "/busy": StatusUnknown} {
		r := Check(context.Background(), hc, srv.URL+path, now)
		if r.Status != want {
			t.Errorf("%s: got %s (%s), want %s", path, r.Status, r.Detail, want)
		}
	}
	if r := Check(context.Background(), hc, srv.URL+"/valid", now); len(r.Contacts) != 1 || r.Expires.Year() != 2027 {
		t.Fatalf("%+v", r)
	}
}

func TestClientBlocksNonPublic(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("secret")) }))
	defer srv.Close()
	r := Check(context.Background(), NewClient(5*time.Second, "test"), srv.URL+"/.well-known/security.txt", now)
	if r.Status != StatusInvalid || !strings.Contains(r.Detail, "non-public") {
		t.Fatalf("loopback must be refused: %+v", r)
	}
	for ip, want := range map[string]bool{"8.8.8.8": true, "2606:4700::1111": true, "10.1.2.3": false, "192.168.1.1": false,
		"127.0.0.1": false, "169.254.169.254": false, "100.64.0.1": false, "::1": false, "fd00::1": false, "::ffff:10.0.0.1": false, "0.0.0.0": false} {
		if got := Public(netip.MustParseAddr(ip)); got != want {
			t.Errorf("Public(%s) = %v", ip, got)
		}
	}
}
