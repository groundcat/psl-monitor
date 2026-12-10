// Package sectxt fetches and validates RFC 9116 security.txt files published
// at https://<suffix>/.well-known/security.txt.
//
// The checks mirror the PSL's own submission validator (publicsuffix/list
// tools/internal/parser/securitytxt.go): HTTPS only (redirects may not drop
// https), HTTP 200, Content-Type text/plain, at least one Contact field and
// an RFC 3339 Expires that has not passed. Differences, for monitoring: 5xx,
// 429 and timeouts are "unknown" (the last conclusive result is kept), and
// connections to non-public addresses are refused.
package sectxt

import (
	"context"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"syscall"
	"time"
)

// Statuses.
const (
	StatusValid   = "valid"   // served over HTTPS, has Contact and a future Expires
	StatusExpired = "expired" // well-formed but the Expires date has passed
	StatusInvalid = "invalid" // served, but not a usable RFC 9116 file
	StatusMissing = "missing" // not published (404/410, no HTTPS server, name does not resolve)
	StatusUnknown = "unknown" // inconclusive (timeout, 5xx, throttled); keep the previous status
)

// Failing reports whether a status means the requirement is not met.
func Failing(status string) bool {
	return status == StatusMissing || status == StatusInvalid || status == StatusExpired
}

// maxBody caps how much is read; real files are a few hundred bytes.
const maxBody = 64 << 10

// Result is one check.
type Result struct {
	Status   string
	Detail   string
	URL      string // final URL after redirects
	Contacts []string
	Expires  time.Time
}

// URL returns the location checked for a suffix (ASCII name, no wildcard).
func URL(name string) string { return "https://" + name + "/.well-known/security.txt" }

// ErrBlocked is returned when a suffix resolves to a non-public address.
var ErrBlocked = errors.New("blocked: resolves to a non-public address")

// NewClient returns an HTTP client for scanning. It refuses to connect to
// loopback, private, link-local and other non-public addresses (suffix DNS
// is controlled by third parties and must not reach internal services),
// ignores proxy settings, and only follows HTTPS redirects.
func NewClient(timeout time.Duration, userAgent string) *http.Client {
	d := &net.Dialer{Timeout: 10 * time.Second, Control: func(network, address string, _ syscall.RawConn) error {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return err
		}
		ip, err := netip.ParseAddr(host)
		if err != nil || !Public(ip) {
			return ErrBlocked
		}
		return nil
	}}
	tr := &http.Transport{
		Proxy:                 nil,
		DialContext:           d.DialContext,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: timeout,
		MaxIdleConns:          64,
		IdleConnTimeout:       30 * time.Second,
		DisableCompression:    false,
	}
	return &http.Client{Timeout: timeout, Transport: uaTransport{tr, userAgent}, CheckRedirect: checkRedirect}
}

type uaTransport struct {
	rt http.RoundTripper
	ua string
}

func (u uaTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if u.ua != "" {
		r.Header.Set("User-Agent", u.ua)
	}
	return u.rt.RoundTrip(r)
}

var errInsecureRedirect = errors.New("redirected to a non-HTTPS URL")

func checkRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return errors.New("stopped after 10 redirects")
	}
	if req.URL.Scheme != "https" {
		return errInsecureRedirect
	}
	return nil
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// Public reports whether an address is a globally routable unicast address.
func Public(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.IsValid() && ip.IsGlobalUnicast() && !ip.IsPrivate() && !ip.IsLoopback() &&
		!ip.IsLinkLocalUnicast() && !ip.IsUnspecified() && !cgnat.Contains(ip)
}

// Check fetches and validates the security.txt at url.
func Check(ctx context.Context, hc *http.Client, url string, now time.Time) Result {
	res := Result{URL: url}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return Result{Status: StatusInvalid, Detail: err.Error(), URL: url}
	}
	req.Header.Set("Accept", "text/plain")
	resp, err := hc.Do(req)
	if err != nil {
		res.Status, res.Detail = classifyErr(ctx, err)
		return res
	}
	defer resp.Body.Close()
	res.URL = resp.Request.URL.String()
	switch {
	case resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone:
		res.Status, res.Detail = StatusMissing, fmt.Sprintf("HTTP %d", resp.StatusCode)
		return res
	case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500:
		res.Status, res.Detail = StatusUnknown, fmt.Sprintf("HTTP %d", resp.StatusCode)
		return res
	case resp.StatusCode != http.StatusOK:
		res.Status, res.Detail = StatusMissing, fmt.Sprintf("HTTP %d", resp.StatusCode)
		return res
	}
	ct := resp.Header.Get("Content-Type")
	if mt, _, _ := mime.ParseMediaType(ct); mt != "text/plain" {
		res.Status, res.Detail = StatusInvalid, fmt.Sprintf("served as %q, not text/plain", ct)
		return res
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		res.Status, res.Detail = classifyErr(ctx, err)
		return res
	}
	p := Parse(string(body))
	res.Contacts, res.Expires = p.Contacts, p.Expires
	switch {
	case len(p.Contacts) == 0:
		res.Status, res.Detail = StatusInvalid, "no Contact field"
	case p.ExpiresRaw == "":
		res.Status, res.Detail = StatusInvalid, "no Expires field"
	case p.Expires.IsZero():
		res.Status, res.Detail = StatusInvalid, fmt.Sprintf("invalid Expires value %q", p.ExpiresRaw)
	case !p.Expires.After(now):
		res.Status, res.Detail = StatusExpired, "expired "+p.Expires.UTC().Format("2006-01-02")
	default:
		res.Status = StatusValid
	}
	return res
}

func classifyErr(ctx context.Context, err error) (string, string) {
	if ctx.Err() != nil {
		return StatusUnknown, "cancelled"
	}
	var dnsErr *net.DNSError
	var netErr net.Error
	switch {
	case errors.Is(err, ErrBlocked):
		return StatusInvalid, ErrBlocked.Error()
	case errors.Is(err, errInsecureRedirect):
		return StatusInvalid, errInsecureRedirect.Error()
	case errors.As(err, &dnsErr) && dnsErr.IsNotFound:
		return StatusMissing, "name does not resolve"
	case errors.Is(err, syscall.ECONNREFUSED):
		return StatusMissing, "no HTTPS server (connection refused)"
	case errors.As(err, &netErr) && netErr.Timeout():
		return StatusUnknown, "timeout"
	case isTLSErr(err):
		return StatusInvalid, "TLS: " + shortErr(err)
	}
	return StatusUnknown, shortErr(err)
}

func isTLSErr(err error) bool {
	s := err.Error()
	return strings.Contains(s, "tls:") || strings.Contains(s, "x509:") || strings.Contains(s, "certificate")
}

func shortErr(err error) string {
	s := err.Error()
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

// Parsed holds the fields relevant for monitoring.
type Parsed struct {
	Contacts   []string
	Expires    time.Time
	ExpiresRaw string
}

// Parse extracts Contact and Expires fields (RFC 9116 section 2.5). Fields in
// an OpenPGP cleartext signature are handled; the signature is not verified.
func Parse(body string) Parsed {
	var p Parsed
	inSig := false
	for _, line := range strings.Split(strings.ReplaceAll(body, "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "-----BEGIN PGP SIGNATURE-----"):
			inSig = true
			continue
		case strings.HasPrefix(line, "-----END PGP SIGNATURE-----"):
			inSig = false
			continue
		case inSig || line == "" || strings.HasPrefix(line, "#"):
			continue
		}
		line = strings.TrimPrefix(line, "- ") // dash-escaped lines in signed files
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "contact":
			if v != "" && len(p.Contacts) < 10 {
				p.Contacts = append(p.Contacts, v)
			}
		case "expires":
			// like the PSL validator: the last Expires wins, RFC 3339 only
			p.ExpiresRaw = v
			p.Expires, _ = time.Parse(time.RFC3339, v)
		}
	}
	return p
}
