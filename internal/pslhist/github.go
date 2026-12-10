package pslhist

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Item is a GitHub pull request or issue.
type Item struct {
	Number   int
	IsPR     bool
	Title    string
	State    string // open, closed, merged
	Author   string
	Created  time.Time
	Closed   time.Time
	Merged   time.Time
	MergedBy string
	Labels   []string
	Updated  time.Time
	// Mentions are domain names found in the title and body.
	Mentions []string
	// MergerKnown: the source reports MergedBy (GraphQL). The REST issues
	// list does not; use Mergers to look it up.
	MergerKnown bool
}

// GitHub reads pull requests and issues of one repository.
type GitHub struct {
	Owner, Repo string
	Token       string // optional; without it the REST API is used (60 req/h, no merger)
	HTTP        *http.Client
	API         string // default https://api.github.com
}

func (g *GitHub) api() string {
	if g.API != "" {
		return strings.TrimRight(g.API, "/")
	}
	return "https://api.github.com"
}

func (g *GitHub) client() *http.Client {
	if g.HTTP != nil {
		return g.HTTP
	}
	return &http.Client{Timeout: 60 * time.Second}
}

// HasToken reports whether authenticated (GraphQL) access is configured.
func (g *GitHub) HasToken() bool { return g.Token != "" }

// Updated calls fn for every PR and issue updated after since (zero = all),
// newest first. It stops early when fn returns false.
func (g *GitHub) Updated(ctx context.Context, since time.Time, fn func(Item) bool) error {
	if g.HasToken() {
		for _, kind := range []string{"pullRequests", "issues"} {
			if err := g.graphql(ctx, kind, since, fn); err != nil {
				return err
			}
		}
		return nil
	}
	return g.rest(ctx, since, fn)
}

const gqlQuery = `query($owner: String!, $name: String!, $cursor: String) {
  repository(owner: $owner, name: $name) {
    %s(first: 100, after: $cursor, orderBy: {field: UPDATED_AT, direction: DESC}) {
      pageInfo { hasNextPage endCursor }
      nodes { number title state createdAt closedAt updatedAt body
        author { login } labels(first: 30) { nodes { name } }
        %s }
    }
  }
}`

type gqlNode struct {
	Number    int        `json:"number"`
	Title     string     `json:"title"`
	State     string     `json:"state"`
	CreatedAt time.Time  `json:"createdAt"`
	ClosedAt  *time.Time `json:"closedAt"`
	UpdatedAt time.Time  `json:"updatedAt"`
	MergedAt  *time.Time `json:"mergedAt"`
	Body      string     `json:"body"`
	Author    *struct {
		Login string `json:"login"`
	} `json:"author"`
	MergedBy *struct {
		Login string `json:"login"`
	} `json:"mergedBy"`
	Labels struct {
		Nodes []struct {
			Name string `json:"name"`
		} `json:"nodes"`
	} `json:"labels"`
}

func (g *GitHub) graphql(ctx context.Context, kind string, since time.Time, fn func(Item) bool) error {
	extra := ""
	if kind == "pullRequests" {
		extra = "mergedAt mergedBy { login }"
	}
	q := fmt.Sprintf(gqlQuery, kind, extra)
	cursor := ""
	for {
		vars := map[string]any{"owner": g.Owner, "name": g.Repo}
		if cursor != "" {
			vars["cursor"] = cursor
		}
		body, _ := json.Marshal(map[string]any{"query": q, "variables": vars})
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, g.api()+"/graphql", bytes.NewReader(body))
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "bearer "+g.Token)
		req.Header.Set("Content-Type", "application/json")
		var out struct {
			Data struct {
				Repository map[string]struct {
					PageInfo struct {
						HasNextPage bool   `json:"hasNextPage"`
						EndCursor   string `json:"endCursor"`
					} `json:"pageInfo"`
					Nodes []gqlNode `json:"nodes"`
				} `json:"repository"`
			} `json:"data"`
			Errors []struct {
				Message string `json:"message"`
			} `json:"errors"`
		}
		if err := g.do(req, &out); err != nil {
			return err
		}
		if len(out.Errors) > 0 {
			return fmt.Errorf("github graphql: %s", out.Errors[0].Message)
		}
		page := out.Data.Repository[kind]
		for _, n := range page.Nodes {
			if !since.IsZero() && !n.UpdatedAt.After(since) {
				return nil
			}
			it := Item{Number: n.Number, IsPR: kind == "pullRequests", Title: n.Title, State: strings.ToLower(n.State),
				Created: n.CreatedAt, Updated: n.UpdatedAt, Mentions: Mentions(n.Title + "\n" + n.Body), MergerKnown: kind == "pullRequests"}
			if n.ClosedAt != nil {
				it.Closed = *n.ClosedAt
			}
			if n.MergedAt != nil {
				it.Merged = *n.MergedAt
			}
			if n.Author != nil {
				it.Author = n.Author.Login
			}
			if n.MergedBy != nil {
				it.MergedBy = n.MergedBy.Login
			}
			for _, l := range n.Labels.Nodes {
				it.Labels = append(it.Labels, l.Name)
			}
			if !fn(it) {
				return nil
			}
		}
		if !page.PageInfo.HasNextPage {
			return nil
		}
		cursor = page.PageInfo.EndCursor
	}
}

type restIssue struct {
	Number    int        `json:"number"`
	Title     string     `json:"title"`
	State     string     `json:"state"`
	Body      string     `json:"body"`
	CreatedAt time.Time  `json:"created_at"`
	ClosedAt  *time.Time `json:"closed_at"`
	UpdatedAt time.Time  `json:"updated_at"`
	User      *struct {
		Login string `json:"login"`
	} `json:"user"`
	Labels []struct {
		Name string `json:"name"`
	} `json:"labels"`
	PullRequest *struct {
		MergedAt *time.Time `json:"merged_at"`
	} `json:"pull_request"`
}

// rest lists issues and PRs via the issues endpoint (no merger information).
func (g *GitHub) rest(ctx context.Context, since time.Time, fn func(Item) bool) error {
	q := url.Values{"state": {"all"}, "sort": {"updated"}, "direction": {"desc"}, "per_page": {"100"}}
	if !since.IsZero() {
		q.Set("since", since.UTC().Format(time.RFC3339))
	}
	next := fmt.Sprintf("%s/repos/%s/%s/issues?%s", g.api(), g.Owner, g.Repo, q.Encode())
	for next != "" {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, next, nil)
		if err != nil {
			return err
		}
		if g.Token != "" {
			req.Header.Set("Authorization", "Bearer "+g.Token)
		}
		req.Header.Set("Accept", "application/vnd.github+json")
		var page []restIssue
		hdr, err := g.doHeader(req, &page)
		if err != nil {
			return err
		}
		for _, n := range page {
			if !since.IsZero() && !n.UpdatedAt.After(since) {
				continue
			}
			it := Item{Number: n.Number, IsPR: n.PullRequest != nil, Title: n.Title, State: n.State,
				Created: n.CreatedAt, Updated: n.UpdatedAt, Mentions: Mentions(n.Title + "\n" + n.Body)}
			if n.ClosedAt != nil {
				it.Closed = *n.ClosedAt
			}
			if n.PullRequest != nil && n.PullRequest.MergedAt != nil {
				it.Merged, it.State = *n.PullRequest.MergedAt, "merged"
			}
			if n.User != nil {
				it.Author = n.User.Login
			}
			for _, l := range n.Labels {
				it.Labels = append(it.Labels, l.Name)
			}
			if !fn(it) {
				return nil
			}
		}
		next = nextLink(hdr.Get("Link"))
	}
	return nil
}

// Mergers looks up who merged each pull request. With a token it batches
// 100 PRs per GraphQL request; without one it uses the single-PR REST
// endpoint and stops before the unauthenticated rate limit (60/h) runs out.
// The result maps PR number to login ("" = not reported, e.g. deleted
// account); PRs not looked up are absent.
func (g *GitHub) Mergers(ctx context.Context, numbers []int) (map[int]string, error) {
	out := map[int]string{}
	if g.HasToken() {
		for start := 0; start < len(numbers); start += 100 {
			chunk := numbers[start:min(start+100, len(numbers))]
			var q strings.Builder
			q.WriteString("query($owner: String!, $name: String!) { repository(owner: $owner, name: $name) {")
			for _, n := range chunk {
				fmt.Fprintf(&q, " p%d: pullRequest(number: %d) { mergedBy { login } }", n, n)
			}
			q.WriteString(" } }")
			body, _ := json.Marshal(map[string]any{"query": q.String(), "variables": map[string]any{"owner": g.Owner, "name": g.Repo}})
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, g.api()+"/graphql", bytes.NewReader(body))
			if err != nil {
				return out, err
			}
			req.Header.Set("Authorization", "bearer "+g.Token)
			req.Header.Set("Content-Type", "application/json")
			var res struct {
				Data struct {
					Repository map[string]*struct {
						MergedBy *struct {
							Login string `json:"login"`
						} `json:"mergedBy"`
					} `json:"repository"`
				} `json:"data"`
				Errors []struct {
					Message string `json:"message"`
				} `json:"errors"`
			}
			if err := g.do(req, &res); err != nil {
				return out, err
			}
			if len(res.Errors) > 0 && res.Data.Repository == nil {
				return out, fmt.Errorf("github graphql: %s", res.Errors[0].Message)
			}
			for _, n := range chunk {
				pr, ok := res.Data.Repository["p"+strconv.Itoa(n)]
				if !ok || pr == nil {
					continue
				}
				out[n] = ""
				if pr.MergedBy != nil {
					out[n] = pr.MergedBy.Login
				}
			}
		}
		return out, nil
	}
	for _, n := range numbers {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("%s/repos/%s/%s/pulls/%d", g.api(), g.Owner, g.Repo, n), nil)
		if err != nil {
			return out, err
		}
		req.Header.Set("Accept", "application/vnd.github+json")
		var pr struct {
			MergedBy *struct {
				Login string `json:"login"`
			} `json:"merged_by"`
		}
		hdr, err := g.doHeader(req, &pr)
		if err != nil {
			return out, err
		}
		out[n] = ""
		if pr.MergedBy != nil {
			out[n] = pr.MergedBy.Login
		}
		// keep a few requests for the next sync's issue listing
		if rem, err := strconv.Atoi(hdr.Get("X-RateLimit-Remaining")); err == nil && rem <= 10 {
			break
		}
	}
	return out, nil
}

var reNext = regexp.MustCompile(`<([^>]+)>;\s*rel="next"`)

func nextLink(h string) string {
	if m := reNext.FindStringSubmatch(h); m != nil {
		return m[1]
	}
	return ""
}

func (g *GitHub) do(req *http.Request, out any) error {
	_, err := g.doHeader(req, out)
	return err
}

func (g *GitHub) doHeader(req *http.Request, out any) (http.Header, error) {
	req.Header.Set("User-Agent", "psl-monitor")
	resp, err := g.client().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		msg := strings.TrimSpace(string(b))
		if len(msg) > 200 {
			msg = msg[:200]
		}
		if resp.Header.Get("X-RateLimit-Remaining") == "0" {
			reset, _ := strconv.ParseInt(resp.Header.Get("X-RateLimit-Reset"), 10, 64)
			return nil, fmt.Errorf("github rate limit exhausted until %s (set GITHUB_TOKEN for 5000 requests/h)", time.Unix(reset, 0).UTC().Format("15:04 UTC"))
		}
		return nil, fmt.Errorf("github HTTP %d: %s", resp.StatusCode, msg)
	}
	return resp.Header, json.Unmarshal(b, out)
}

var (
	reHTMLComment = regexp.MustCompile(`(?s)<!--.*?-->`)
	reDomain      = regexp.MustCompile(`(?i)(?:^|[^\w.@-])(?:\*\.|!)?((?:[\p{L}\p{N}](?:[\p{L}\p{N}-]{0,61}[\p{L}\p{N}])?\.)+[\p{L}][\p{L}\p{N}-]{0,62})`)
)

// boilerplate hosts that appear in almost every PR and never identify a
// requested domain.
var mentionStop = map[string]bool{
	"github.com": true, "publicsuffix.org": true, "www.publicsuffix.org": true, "raw.githubusercontent.com": true,
	"datatracker.ietf.org": true, "www.rfc-editor.org": true, "rfc-editor.org": true, "www.iana.org": true,
	// RFC 2606 examples used throughout the PR template and docs
	"example.com": true, "example.org": true, "example.net": true, "www.example.com": true,
}

// Mentions extracts distinct lower-case domain names from text, ignoring
// HTML comments (the PR template's instructions).
func Mentions(text string) []string {
	text = reHTMLComment.ReplaceAllString(text, " ")
	seen := map[string]bool{}
	var out []string
	for _, m := range reDomain.FindAllStringSubmatch(text, -1) {
		d := strings.ToLower(strings.TrimRight(m[1], "."))
		if seen[d] || mentionStop[d] || !strings.Contains(d, ".") || len(d) > 253 {
			continue
		}
		// skip file names that look like domains
		if strings.HasSuffix(d, ".dat") || strings.HasSuffix(d, ".md") || strings.HasSuffix(d, ".go") || strings.HasSuffix(d, ".txt") {
			continue
		}
		seen[d] = true
		out = append(out, d)
		if len(out) >= 200 {
			break
		}
	}
	return out
}
