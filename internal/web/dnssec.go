package web

import (
	"net/http"
	"strings"

	"psl-monitor/internal/checker"
	"psl-monitor/internal/store"
)

type dnssecData struct {
	Items                       []store.DNSSECDomain
	Counts                      map[string]int
	Total, Matches, Page, Pages int
	Last                        store.Run
}

func (s *Server) dnssec(w http.ResponseWriter, r *http.Request) {
	domains, err := s.St.DNSSECDomains(r.Context())
	if err != nil {
		http.Error(w, "Could not load DNSSEC results", 500)
		return
	}
	q := r.URL.Query()
	term := strings.ToLower(strings.TrimSpace(q.Get("q")))
	status := q.Get("status")
	d := dnssecData{Counts: map[string]int{}}
	d.Last, _ = s.St.LastRun(checker.KindDNSSEC)
	for _, dom := range domains {
		if term != "" && !strings.Contains(dom.Name, term) && !strings.Contains(strings.ToLower(dom.UName), term) && !strings.Contains(strings.ToLower(dom.Entity), term) {
			continue
		}
		d.Counts[dom.Status]++
		d.Total++
		if status == "" || status == dom.Status {
			d.Items = append(d.Items, dom)
		}
	}
	const per = 100
	d.Matches = len(d.Items)
	d.Pages = (d.Matches + per - 1) / per
	d.Page = max(1, min(d.Pages, atoi(q.Get("page"), 1)))
	start := (d.Page - 1) * per
	d.Items = d.Items[start:min(start+per, d.Matches)]
	s.render(w, r, "dnssec", page{Title: "DNSSEC", Nav: "dnssec", Data: d})
}
