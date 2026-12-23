package web

import (
	"net/http"
	"sort"
	"strings"

	"psl-monitor/internal/checker"
	"psl-monitor/internal/securitydns"
	"psl-monitor/internal/store"
)

type resolverCounts struct {
	securitydns.Provider
	Blocked, Clean, Unknown int
}
type securityStats struct {
	Total, Peak int
	Counts      map[string]int
	Providers   []resolverCounts
}

func securitySummary(domains []store.SecurityDomain) securityStats {
	stats := securityStats{Total: len(domains), Peak: 1, Counts: map[string]int{}}
	for _, p := range securitydns.Providers {
		stats.Providers = append(stats.Providers, resolverCounts{Provider: p})
	}
	for _, d := range domains {
		stats.Counts[d.Status]++
		if d.Status == "unchecked" || d.Status == securitydns.Skipped || d.Query == securitydns.Unknown {
			continue
		}
		for i := range stats.Providers {
			p := &stats.Providers[i]
			switch d.Verdicts[p.Name] {
			case securitydns.Blocked:
				p.Blocked++
				stats.Peak = max(stats.Peak, p.Blocked)
			case securitydns.Clean:
				p.Clean++
			default:
				p.Unknown++
			}
		}
	}
	return stats
}

type securityPage struct {
	securityStats
	Items                []store.SecurityDomain
	History              []store.SecurityCheck
	Domain               string
	Page, Pages, Matches int
	Last                 store.Run
}

func (s *Server) security(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	domains, err := s.St.SecurityDomains(r.Context(), q.Get("section"))
	if err != nil {
		http.Error(w, "Could not load DNS checks", 500)
		return
	}
	d := securityPage{securityStats: securitySummary(domains), Domain: q.Get("domain")}
	d.Last, _ = s.St.LastRun(checker.KindSecurity)
	term := strings.ToLower(strings.TrimSpace(q.Get("q")))
	for _, dom := range domains {
		if d.Domain != "" {
			if dom.Name == d.Domain {
				d.Items = append(d.Items, dom)
			}
			continue
		}
		if !strings.Contains(dom.Name, term) || (q.Get("status") != "" && q.Get("status") != dom.Status) || len(dom.Blocked) < atoi(q.Get("min"), 0) {
			continue
		}
		if provider := q.Get("resolver"); provider != "" && dom.Verdicts[provider] != orDefault(q.Get("result"), securitydns.Blocked) {
			continue
		}
		d.Items = append(d.Items, dom)
	}
	if d.Domain != "" {
		if len(d.Items) == 0 {
			http.NotFound(w, r)
			return
		}
		d.History, err = s.St.SecurityHistory(r.Context(), d.Domain)
		if err != nil {
			http.Error(w, "Could not load DNS history", 500)
			return
		}
	}
	sort.SliceStable(d.Items, func(i, j int) bool { return len(d.Items[i].Blocked) > len(d.Items[j].Blocked) })
	const per = 100
	d.Matches = len(d.Items)
	d.Pages = (d.Matches + per - 1) / per
	d.Page = max(1, min(d.Pages, atoi(q.Get("page"), 1)))
	start := (d.Page - 1) * per
	d.Items = d.Items[start:min(start+per, d.Matches)]
	s.render(w, r, "security", page{Title: "Security", Nav: "security", Data: d})
}
