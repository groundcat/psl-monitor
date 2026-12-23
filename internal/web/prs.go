package web

import (
	"encoding/csv"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"psl-monitor/internal/checker"
	"psl-monitor/internal/pslhist"
	"psl-monitor/internal/store"
)

const ghRepo = "https://github.com/publicsuffix/list"

type takenoverData struct {
	Items                       []store.TakeoverCandidate
	Total, Domains, Page, Pages int
}

func (s *Server) takenover(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	items, err := s.St.TakeoverCandidates(r.Context(), q.Get("section"), strings.TrimSpace(q.Get("q")))
	if err != nil {
		http.Error(w, "Could not compare registration and PSL dates", 500)
		return
	}
	names := map[string]bool{}
	for _, item := range items {
		names[item.TargetName] = true
	}
	const per = 100
	d := takenoverData{Total: len(items), Domains: len(names), Pages: (len(items) + per - 1) / per}
	d.Page = max(1, min(d.Pages, atoi(q.Get("page"), 1)))
	start := (d.Page - 1) * per
	d.Items = items[start:min(start+per, len(items))]
	s.render(w, r, "takenover", page{Title: "Takenover", Nav: "takenover", Data: d})
}

// ---- PR page: one row per rule with the PR that added it

type prsData struct {
	Items   []store.PRRow
	Total   int
	Page    int
	Pages   int
	PerPage int
	Filter  store.PRFilter
	Labels  []string
	Stats   store.PRHistStats
	LastRun store.Run
	HasRun  bool
	GHError string
	Export  string
}

func (s *Server) prFilter(r *http.Request) (store.PRFilter, int, int) {
	q := r.URL.Query()
	f := store.PRFilterFromQuery(q.Get)
	per := atoi(q.Get("per"), 100)
	if per < 10 || per > 1000 {
		per = 100
	}
	pg := atoi(q.Get("page"), 1)
	if pg < 1 {
		pg = 1
	}
	f.Limit, f.Offset = per, (pg-1)*per
	return f, pg, per
}

func (s *Server) prs(w http.ResponseWriter, r *http.Request) {
	f, pg, per := s.prFilter(r)
	d := prsData{Page: pg, PerPage: per, Filter: f, Labels: s.St.GHLabels(), Stats: s.St.PRHistStats(), GHError: s.St.GetSetting(pslhist.KeyLastError, "")}
	d.LastRun, d.HasRun = s.St.LastRun(checker.KindPRHist)
	if user(r) == nil {
		d.LastRun.TriggeredBy = ""
		if d.GHError != "" {
			d.GHError = "GitHub metadata could not be refreshed"
		}
	}
	items, total, err := s.St.SearchPRRows(f)
	q := r.URL.Query()
	q.Del("page")
	d.Export = q.Encode()
	if err != nil {
		s.render(w, r, "prs", page{Title: "PR", Nav: "prs", Error: err.Error(), Data: d})
		return
	}
	d.Items, d.Total, d.Pages = items, total, (total+per-1)/per
	s.render(w, r, "prs", page{Title: "PR", Nav: "prs", Data: d})
}

// prsExport serves the filtered PR table as CSV.
func (s *Server) prsExport(w http.ResponseWriter, r *http.Request) {
	f, _, _ := s.prFilter(r)
	f.Limit, f.Offset = 200000, 0
	items, _, err := s.St.SearchPRRows(f)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=pslmon-prs-%s.csv", time.Now().UTC().Format("20060102-1504")))
	cw := csv.NewWriter(w)
	cw.Write([]string{"section", "rule", "unicode", "entity", "submitter", "line", "pr", "bug", "title", "requestor", "request_date", "merge_date", "merger", "labels", "commit", "touches"})
	for _, x := range items {
		pr, bug := "", ""
		if x.OriginPR > 0 {
			pr = strconv.Itoa(x.OriginPR)
		}
		if x.OriginBug > 0 {
			bug = strconv.Itoa(x.OriginBug)
		}
		cw.Write([]string{x.Section, x.Raw, x.UName, x.Entity, x.Submitter, strconv.Itoa(x.Line), pr, bug, orDefault(x.Title, x.OriginSubject), x.RequestorOrAuthor(),
			fmtDate(x.Requested), fmtDate(x.MergeDate()), x.MergedBy, strings.Join(x.Labels, ";"), x.OriginHash, strconv.Itoa(x.Touches)})
	}
	cw.Flush()
}

// ---- one pull request (or issue): requested rules + related history grids

type prGrid struct {
	Rule    store.PRRule
	Matches []store.Match
	History []store.HistoryEntry
}

type prDetailData struct {
	Number   int
	Item     store.GHItem
	HasItem  bool
	Open     *store.OpenPR
	Grids    []prGrid
	Rules    int // requested rules in total
	Omitted  int // rules without a grid (page limit)
	Markdown string
	MDCut    bool
}

// maxGrids bounds the work and page size for very large PRs (e.g. bulk
// AWS submissions with hundreds of rules); the rest is listed by name.
const maxGrids = 60

// maxComment is GitHub's comment size limit (characters).
const maxComment = 65536

func (s *Server) prDetail(w http.ResponseWriter, r *http.Request) {
	n := int(pathID(r))
	if n <= 0 {
		http.NotFound(w, r)
		return
	}
	d := prDetailData{Number: n}
	d.Item, d.HasItem = s.St.GetGHItem(n)
	for _, p := range s.St.ListOpenPRs() {
		if p.Number == n {
			p := p
			d.Open = &p
		}
	}
	if d.Open != nil && user(r) == nil && d.Open.Error != "" {
		d.Open.Error = "could not analyse this pull request"
	}
	rules := s.St.RequestedRules(n)
	d.Rules = len(rules)
	for i, ru := range rules {
		if i >= maxGrids {
			d.Omitted = len(rules) - maxGrids
			break
		}
		g := prGrid{Rule: ru, Matches: s.St.Matches(ru.Name, ru.Reg, n, 50)}
		g.History = s.St.RuleHistory([]string{ru.Rule})
		d.Grids = append(d.Grids, g)
	}
	if !d.HasItem && len(d.Grids) == 0 {
		http.NotFound(w, r)
		return
	}
	d.Markdown, d.MDCut = prMarkdown(d, rules[min(len(rules), maxGrids):])
	title := fmt.Sprintf("PR #%d", n)
	if d.HasItem && !d.Item.IsPR {
		title = fmt.Sprintf("Issue #%d", n)
	}
	s.render(w, r, "pr", page{Title: title, Nav: "prs", Data: d})
}

// prMarkdown renders the review-context comment: one table per requested
// domain, one row per related PR / issue / Bugzilla bug.
// It stays under GitHub's comment size limit; cut reports truncation.
func prMarkdown(d prDetailData, rest []store.PRRule) (md string, cut bool) {
	const footer = "<sub>Generated by psl-monitor from the publicsuffix/list git history and GitHub. Matches cover the same name and its registrable domain.</sub>\n"
	var b strings.Builder
	b.WriteString("<!-- psl-monitor:history -->\n")
	fmt.Fprintf(&b, "### History of the requested domains\n\n")
	if len(d.Grids) == 0 {
		b.WriteString("_No rule changes found in this pull request._\n")
		return b.String(), false
	}
	budget := maxComment - len(footer) - 400
	for i, g := range d.Grids {
		var gb strings.Builder
		writeGrid(&gb, g)
		if b.Len()+gb.Len() > budget {
			fmt.Fprintf(&b, "_…%d more domain(s) omitted to fit GitHub's comment size limit; see the PR page in psl-monitor._\n\n", len(d.Grids)-i+len(rest))
			return b.String() + footer, true
		}
		b.WriteString(gb.String())
	}
	if len(rest) > 0 {
		var names []string
		for _, r := range rest {
			names = append(names, "`"+r.Rule+"`")
		}
		line := fmt.Sprintf("_%d more requested rule(s) not expanded: %s_\n\n", len(rest), strings.Join(names, ", "))
		if b.Len()+len(line) > budget {
			line = fmt.Sprintf("_%d more requested rule(s) not expanded._\n\n", len(rest))
		}
		b.WriteString(line)
	}
	return b.String() + footer, false
}

func writeGrid(b *strings.Builder, g prGrid) {
	{
		fmt.Fprintf(b, "#### `%s` (%s, %s)\n\n", g.Rule.Rule, g.Rule.Change, orDefault(g.Rule.Section, "?"))
		if len(g.Matches) == 0 {
			b.WriteString("No earlier pull requests, issues or list changes found.\n\n")
			return
		}
		b.WriteString("| # | Title | Type | State | Author | Date | Relation |\n|---|---|---|---|---|---|---|\n")
		for _, m := range g.Matches {
			ref, typ := "", "issue"
			switch {
			case m.Number > 0:
				ref = fmt.Sprintf("#%d", m.Number)
				if m.IsPR {
					typ = "PR"
				}
			case m.Bug > 0:
				ref, typ = fmt.Sprintf("[bug %d](https://bugzilla.mozilla.org/show_bug.cgi?id=%d)", m.Bug, m.Bug), "Bugzilla"
			default:
				ref, typ = "—", "commit"
			}
			fmt.Fprintf(b, "| %s | %s | %s | %s | %s | %s | %s |\n", ref, mdCell(m.Title), typ, m.State, mdCell(m.Author), fmtDate(m.Date), mdCell(strings.Join(m.Relation, "; ")))
		}
		b.WriteString("\n")
	}
}

func mdCell(s string) string {
	if r := []rune(s); len(r) > 120 {
		s = string(r[:117]) + "…"
	}
	s = strings.ReplaceAll(s, "|", "\\|")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "@", "@\u200b") // never ping people from a pasted comment
	return s
}

// ---- open pull requests

func (s *Server) openPRs(w http.ResponseWriter, r *http.Request) {
	items := s.St.ListOpenPRs()
	if user(r) == nil {
		for i := range items {
			if items[i].Error != "" {
				items[i].Error = "could not analyse"
			}
		}
	}
	s.render(w, r, "openprs", page{Title: "Open PRs", Nav: "prs", Data: items})
}
