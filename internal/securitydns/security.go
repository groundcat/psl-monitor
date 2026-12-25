// Package securitydns compares filtered DNS with ordinary resolution.
package securitydns

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"slices"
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
	query func(context.Context, string, string, uint16) *dns.Msg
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
	return Scanner{query: func(ctx context.Context, url, name string, typ uint16) *dns.Msg {
		if limits[url].Wait(ctx) != nil {
			return nil
		}
		return exchange(ctx, client, url, name, typ, false)
	}}
}

// Use an address query when a suffix resolves but is not a zone apex.
func (s Scanner) Check(ctx context.Context, name string) Result {
	result := Result{Verdicts: map[string]string{}}
	var typ uint16
	var first *dns.Msg
	var firstIndex int
	baseline := Skipped
	for _, qt := range []uint16{dns.TypeNS, dns.TypeA, dns.TypeAAAA} {
		for i, url := range controls {
			answer := s.query(ctx, url, name, qt)
			switch classify(answer, qt) {
			case Clean:
				first, firstIndex = answer, i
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
	// Only spend a second baseline query on suspected blocks. Share it
	// across the providers, including when the first baseline failed.
	secondBaseline := sync.OnceValue(func() *dns.Msg {
		if firstIndex != 0 { // first resolver already failed for this type
			return nil
		}
		return s.query(ctx, controls[1], name, typ)
	})
	var wg sync.WaitGroup
	var mu sync.Mutex
	for _, p := range Providers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			probe := func(domain string) string {
				answer := s.query(ctx, p.URL, domain, typ)
				if redirected(p.Name, answer, typ) {
					return Blocked
				}
				return classify(answer, typ)
			}
			v := probe(name)
			if v == Blocked {
				second := secondBaseline()
				if classify(second, typ) != Clean || redirected(p.Name, first, typ) || redirected(p.Name, second, typ) ||
					probe(name) != Blocked || probe("example.com") != Clean {
					v = Unknown
				}
			}
			mu.Lock()
			result.Verdicts[p.Name] = v
			mu.Unlock()
		}()
	}
	wg.Wait()
	return result
}

// Observations and limitations: docs/security-dns-responses.md. Match only
// the relevant provider and exact address set, never arbitrary CDN drift.
func redirected(provider string, m *dns.Msg, typ uint16) bool {
	if m == nil || m.Rcode != dns.RcodeSuccess {
		return false
	}
	var addresses []string
	for _, rr := range m.Answer {
		switch v := rr.(type) {
		case *dns.CNAME:
			if provider == "SWITCH" && strings.EqualFold(v.Target, "landingpage.ph.rpz.switch.ch.") {
				return true
			}
		case *dns.A:
			if typ == dns.TypeA {
				addresses = append(addresses, v.A.String())
			}
		case *dns.AAAA:
			if typ == dns.TypeAAAA {
				addresses = append(addresses, v.AAAA.String())
			}
		}
	}
	switch provider {
	case "CIRA Canadian Shield":
		return len(addresses) == 2 && slices.Contains(addresses, "75.2.78.236") && slices.Contains(addresses, "99.83.179.4")
	case "DNS4EU":
		return len(addresses) == 1 && (addresses[0] == "51.15.69.11" || addresses[0] == "2001:bc8:1640:3ffd:dc00:ff:fe4a:3ec9")
	case "SWITCH":
		return len(addresses) == 1 && (addresses[0] == "130.59.170.228" || addresses[0] == "2001:620:0:402a::2aa")
	}
	return false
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
	if m == nil {
		return Unknown
	}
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
