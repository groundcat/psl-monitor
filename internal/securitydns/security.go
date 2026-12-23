// Package securitydns compares filtered DNS with ordinary resolution.
package securitydns

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/time/rate"
)

type Provider struct{ Name, URL string }

var Providers = []Provider{
	{"Quad9", "https://dns.quad9.net/dns-query"},
	{"ControlD", "https://freedns.controld.com/p1"},
	{"Cloudflare", "https://security.cloudflare-dns.com/dns-query"},
	{"CleanBrowsing", "https://doh.cleanbrowsing.org/doh/security-filter/"},
	{"CIRA Canadian Shield", "https://protected.canadianshield.cira.ca/dns-query"},
	{"DNS4EU", "https://protective.joindns4.eu/dns-query"},
	{"SWITCH", "https://dns.switch.ch/dns-query"},
	{"CERT-EE", "https://dns.cert.ee/dns-query"},
}

var controls = []string{"https://cloudflare-dns.com/dns-query", "https://dns.google/dns-query"}

const (
	Clean   = "clean"
	Blocked = "blocked"
	Unknown = "unknown"
	Skipped = "skipped"
)

type Result struct {
	Query    string
	Verdicts map[string]string
}

type Scanner struct {
	query func(context.Context, string, string, uint16) string
}

func New() Scanner {
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	limits := map[string]*rate.Limiter{}
	for _, url := range controls {
		limits[url] = rate.NewLimiter(5, 2)
	}
	for _, p := range Providers {
		limits[p.URL] = rate.NewLimiter(5, 2)
	}
	return Scanner{query: func(ctx context.Context, url, name string, typ uint16) string {
		if limits[url].Wait(ctx) != nil {
			return Unknown
		}
		return lookup(ctx, client, url, name, typ)
	}}
}

// Use an address query when a suffix resolves but is not a zone apex.
func (s Scanner) Check(ctx context.Context, name string) Result {
	result := Result{Verdicts: map[string]string{}}
	var typ uint16
	baseline := Skipped
	for _, qt := range []uint16{dns.TypeNS, dns.TypeA, dns.TypeAAAA} {
		for _, url := range controls {
			switch s.query(ctx, url, name, qt) {
			case Clean:
				typ = qt
			case Unknown:
				baseline = Unknown
			}
			if typ != 0 {
				break
			}
		}
		if typ != 0 || ctx.Err() != nil {
			break
		}
	}
	if typ == 0 {
		result.Query = baseline
		return result
	}
	result.Query = dns.TypeToString[typ]
	var wg sync.WaitGroup
	var mu sync.Mutex
	for _, p := range Providers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			v := s.query(ctx, p.URL, name, typ)
			if v == Blocked {
				v = s.query(ctx, p.URL, name, typ)
			}
			if v == Blocked && s.query(ctx, p.URL, "example.com", typ) != Clean {
				v = Unknown
			}
			mu.Lock()
			result.Verdicts[p.Name] = v
			mu.Unlock()
		}()
	}
	wg.Wait()
	return result
}

func lookup(ctx context.Context, client *http.Client, url, name string, typ uint16) string {
	m := exchange(ctx, client, url, name, typ, false)
	if m == nil {
		return Unknown
	}
	return classify(m, typ)
}

func exchange(ctx context.Context, client *http.Client, url, name string, typ uint16, dnssec bool) *dns.Msg {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var q dns.Msg
	q.SetQuestion(dns.Fqdn(name), typ)
	q.Id = 0
	if dnssec {
		q.SetEdns0(1232, true)
		q.AuthenticatedData = true
	}
	wire, err := q.Pack()
	if err != nil {
		return nil
	}
	req, err := http.NewRequestWithContext(ctx, "POST", url, bytes.NewReader(wire))
	if err != nil {
		return nil
	}
	req.Header.Set("Accept", "application/dns-message")
	req.Header.Set("Content-Type", "application/dns-message")
	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 65536))
	var m dns.Msg
	if err != nil || len(body) > 65535 || m.Unpack(body) != nil || !m.Response || m.Truncated || m.Id != q.Id || len(m.Question) != 1 || m.Question[0] != q.Question[0] {
		return nil
	}
	return &m
}

func classify(m *dns.Msg, typ uint16) string {
	switch m.Rcode {
	case dns.RcodeNameError, dns.RcodeRefused:
		return Blocked
	case dns.RcodeSuccess:
	default:
		return Unknown
	}
	for _, rr := range m.Answer {
		if rr.Header().Rrtype != typ {
			continue
		}
		switch v := rr.(type) {
		case *dns.NS:
			if v.Ns != "." && net.ParseIP(strings.TrimSuffix(v.Ns, ".")) == nil {
				return Clean
			}
		case *dns.A:
			if !v.A.IsUnspecified() && !v.A.IsLoopback() {
				return Clean
			}
		case *dns.AAAA:
			if !v.AAAA.IsUnspecified() && !v.AAAA.IsLoopback() {
				return Clean
			}
		}
	}
	return Blocked
}
