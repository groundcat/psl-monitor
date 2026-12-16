package pslhist

import (
	"context"
	"fmt"
	"strings"
	"time"

	"psl-monitor/internal/psl"
	"psl-monitor/internal/store"
)

// Settings keys for incremental state.
const (
	KeyHead      = "prhist.head"       // last ingested main commit
	KeyGHSince   = "prhist.gh_updated" // newest GitHub updated_at seen (RFC 3339)
	KeyLastError = "prhist.error"
)

// Syncer updates the PR history cache.
type Syncer struct {
	St   *store.Store
	Repo *Repo
	GH   *GitHub
	Logf func(level, format string, a ...any)
	// Progress reports units of work (optional).
	Progress func(total, done int)
}

func (s *Syncer) logf(level, format string, a ...any) {
	if s.Logf != nil {
		s.Logf(level, format, a...)
	}
}

// Result summarises a sync.
type Result struct {
	Commits, GHItems, OpenPRs, Analyzed, Mergers int
	Rebuilt                                      bool
}

// Run fetches the repository, ingests new commits, refreshes GitHub metadata
// (incrementally) and analyses open pull requests whose head changed.
// full forces a rebuild of the git-derived history.
func (s *Syncer) Run(ctx context.Context, full bool) (Result, error) {
	var res Result
	head, err := s.Repo.Sync(ctx)
	if err != nil {
		return res, err
	}
	if err := s.ingest(ctx, head, full, &res); err != nil {
		return res, err
	}
	if s.GH != nil {
		if err := s.github(ctx, full, &res); err != nil {
			// git history is still useful without GitHub metadata
			s.logf("warn", "GitHub metadata: %v", err)
			s.St.SetSetting(KeyLastError, err.Error())
		} else {
			s.St.SetSetting(KeyLastError, "")
		}
		if err := s.openPRs(ctx, head, &res); err != nil {
			s.logf("warn", "open PR analysis: %v", err)
		}
	}
	return res, ctx.Err()
}

func (s *Syncer) ingest(ctx context.Context, head string, full bool, res *Result) error {
	since := s.St.GetSetting(KeyHead, "")
	if since == head && !full {
		s.logf("info", "PSL repository unchanged at %s", short(head))
		// sizes may still be missing (e.g. history ingested by an older version)
		return s.measureSizes(ctx)
	}
	if full || since == "" {
		since = ""
		res.Rebuilt = true
		if err := s.St.ResetPRHistory(ctx); err != nil {
			return err
		}
	} else if _, err := s.Repo.git(ctx, "merge-base", "--is-ancestor", since, head); err != nil {
		// history was rewritten upstream: rebuild
		s.logf("warn", "previous head %s is not an ancestor of %s; rebuilding history", short(since), short(head))
		since, res.Rebuilt = "", true
		if err := s.St.ResetPRHistory(ctx); err != nil {
			return err
		}
	}
	w, err := s.St.NewHistoryWriter(ctx)
	if err != nil {
		return err
	}
	n, err := s.Repo.History(ctx, since, head, func(c *Commit, ch []RuleChange) error {
		rows := make([]store.RuleChangeRow, len(ch))
		for i, x := range ch {
			rows[i] = store.RuleChangeRow{Rule: x.Rule, Name: RuleName(x.Rule), Change: x.Change}
		}
		return w.Add(ctx, store.PSLCommit{Hash: c.Hash, TS: c.Time, Author: c.Author, Subject: c.Subject, PR: c.PR, Bug: c.Bug}, rows)
	})
	if err != nil {
		w.Abort()
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	res.Commits = n
	if err := s.St.RefreshRuleOrigins(ctx); err != nil {
		return err
	}
	if err := s.measureSizes(ctx); err != nil {
		return err
	}
	s.logf("info", "ingested %d list-changing commits up to %s", n, short(head))
	return s.St.SetSetting(KeyHead, head)
}

// measureSizes counts the entries of the list at every list-changing
// commit not measured yet. Sizes never change once cached.
func (s *Syncer) measureSizes(ctx context.Context) error {
	todo := s.St.UnsizedCommits()
	if len(todo) == 0 {
		return nil
	}
	sizes, err := s.Repo.Sizes(ctx, todo)
	if err != nil {
		return err
	}
	m := make(map[string]store.CommitSize, len(sizes))
	for h, z := range sizes {
		cs := store.CommitSize{Total: z.Total, ICANN: -1, Private: -1}
		if z.Split {
			cs.ICANN, cs.Private = z.ICANN, z.Private
		}
		m[h] = cs
	}
	// commits without any list file (should not happen) are marked 0 so
	// they are not re-read on every sync
	for _, h := range todo {
		if _, ok := m[h]; !ok {
			m[h] = store.CommitSize{Total: 0, ICANN: -1, Private: -1}
		}
	}
	if err := s.St.SaveSizes(ctx, m); err != nil {
		return err
	}
	s.logf("info", "measured the list size at %d commit(s)", len(sizes))
	return nil
}

// RefreshOrigins recomputes rule origins after a PSL sync added rules.
func RefreshOrigins(ctx context.Context, st *store.Store) error { return st.RefreshRuleOrigins(ctx) }

func (s *Syncer) github(ctx context.Context, full bool, res *Result) error {
	var since time.Time
	if !full {
		since, _ = time.Parse(time.RFC3339, s.St.GetSetting(KeyGHSince, ""))
	}
	newest := since
	var batch []store.GHItem
	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		err := s.St.SaveGHItems(ctx, batch)
		res.GHItems += len(batch)
		batch = batch[:0]
		if s.Progress != nil {
			s.Progress(0, res.GHItems)
		}
		return err
	}
	var ferr error
	err := s.GH.Updated(ctx, since, func(it Item) bool {
		if it.Updated.After(newest) {
			newest = it.Updated
		}
		state := it.State
		if it.IsPR && !it.Merged.IsZero() {
			state = "merged"
		}
		var mentions []string
		for _, m := range it.Mentions {
			mentions = append(mentions, psl.ToASCII(m))
		}
		batch = append(batch, store.GHItem{Number: it.Number, IsPR: it.IsPR, Title: it.Title, State: state, Author: it.Author,
			Created: it.Created, Closed: it.Closed, Merged: it.Merged, MergedBy: it.MergedBy, Labels: it.Labels, Updated: it.Updated, Mentions: mentions,
			MergerKnown: it.MergerKnown})
		if len(batch) >= 500 {
			if ferr = flush(); ferr != nil {
				return false
			}
		}
		return ctx.Err() == nil
	})
	if ferr != nil {
		return ferr
	}
	if err := flush(); err != nil {
		return err
	}
	if err != nil {
		return err
	}
	if !newest.IsZero() {
		s.St.SetSetting(KeyGHSince, newest.UTC().Format(time.RFC3339))
	}
	s.logf("info", "GitHub: %d pull requests / issues updated", res.GHItems)
	return s.backfillMergers(ctx, res)
}

// backfillMergers looks up mergers that the issue listing could not provide
// (REST without a token, or items cached before a token was configured).
// Without a token this proceeds a few dozen PRs per sync.
func (s *Syncer) backfillMergers(ctx context.Context, res *Result) error {
	limit := 50
	if s.GH.HasToken() {
		limit = 5000
	}
	pending := s.St.MergerPending(limit)
	if len(pending) == 0 {
		return nil
	}
	m, err := s.GH.Mergers(ctx, pending)
	if serr := s.St.SetMergers(ctx, m); serr != nil {
		return serr
	}
	res.Mergers = len(m)
	left := s.St.PRHistStats().MergerPending
	s.logf("info", "GitHub: looked up %d merger(s); %d merged PR(s) still pending", len(m), left)
	if left > 0 && !s.GH.HasToken() {
		s.logf("warn", "merger names are filled in gradually without GITHUB_TOKEN (60 GitHub requests/h); set it to fetch all at once")
	}
	return err
}

// openPRs diffs each open PR's list file against its merge base with main
// and stores the requested rules. PRs whose head did not move are skipped.
func (s *Syncer) openPRs(ctx context.Context, head string, res *Result) error {
	if err := s.St.PruneOpenPRs(ctx); err != nil {
		return err
	}
	open := s.St.OpenPRNumbers()
	res.OpenPRs = len(open)
	mainList, err := s.listAt(ctx, head)
	if err != nil {
		return err
	}
	icann := mainList.ICANN()
	heads, err := s.Repo.FetchPRs(ctx, open)
	if err != nil {
		return err
	}
	s.Repo.PruneRefs(ctx, heads)
	for i, n := range open {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if s.Progress != nil {
			s.Progress(len(open), i)
		}
		prHead, ok := heads[n]
		if !ok {
			s.St.SaveOpenPR(ctx, n, "", "", "could not fetch refs/pull/N/head", nil)
			continue
		}
		if old, _ := s.St.OpenPRHead(n); old == prHead {
			continue
		}
		base, err := s.Repo.MergeBase(ctx, head, prHead)
		if err != nil {
			s.St.SaveOpenPR(ctx, n, prHead, "", shortErr(err), nil)
			continue
		}
		rules, err := s.diffPR(ctx, base, prHead, icann)
		msg := ""
		if err != nil {
			msg = shortErr(err)
		}
		if err := s.St.SaveOpenPR(ctx, n, prHead, base, msg, rules); err != nil {
			return err
		}
		res.Analyzed++
	}
	s.logf("info", "open PRs: %d, analysed %d with a new head", len(open), res.Analyzed)
	return nil
}

func (s *Syncer) listAt(ctx context.Context, commit string) (*psl.List, error) {
	b, err := s.Repo.ListAt(ctx, commit)
	if err != nil {
		return nil, err
	}
	return psl.ParseAny(b)
}

// diffPR returns the rules added/removed between base and the PR head, with
// the block metadata (entity, submitter) from the PR's version of the file.
func (s *Syncer) diffPR(ctx context.Context, base, prHead string, icann *psl.Matcher) ([]store.PRRule, error) {
	a, err := s.listAt(ctx, base)
	if err != nil {
		return nil, fmt.Errorf("base list: %w", err)
	}
	b, err := s.listAt(ctx, prHead)
	if err != nil {
		// PR does not touch / has no list file: nothing requested
		if strings.Contains(err.Error(), "does not exist") || strings.Contains(err.Error(), "exists on disk, but not in") {
			return nil, nil
		}
		return nil, fmt.Errorf("PR list: %w", err)
	}
	return DiffLists(a, b, icann), nil
}

// DiffLists returns rules added or removed from a to b.
func DiffLists(a, b *psl.List, icann *psl.Matcher) []store.PRRule {
	key := func(r psl.Rule) string { return r.Section + "|" + r.Raw }
	ina := map[string]psl.Rule{}
	for _, r := range a.Rules {
		ina[key(r)] = r
	}
	inb := map[string]bool{}
	var out []store.PRRule
	mk := func(r psl.Rule, change string) store.PRRule {
		reg := r.Name
		if icann != nil && r.Section == psl.SectionPrivate {
			reg, _ = icann.Registrable(r.Name)
		}
		return store.PRRule{Rule: r.Raw, Name: r.Name, Reg: reg, Section: r.Section, Entity: r.Entity, Submitter: r.Submitter, Change: change}
	}
	for _, r := range b.Rules {
		inb[key(r)] = true
		if _, ok := ina[key(r)]; !ok {
			out = append(out, mk(r, ChangeAdded))
		}
	}
	for _, r := range a.Rules {
		if !inb[key(r)] {
			out = append(out, mk(r, ChangeRemoved))
		}
	}
	return out
}

// RuleName strips wildcard / exception markers and converts to ASCII, like
// psl.Parse does for rule names.
func RuleName(rule string) string {
	n := strings.TrimPrefix(rule, "!")
	for strings.HasPrefix(n, "*.") {
		n = n[2:]
	}
	return psl.ToASCII(n)
}

func short(h string) string {
	if len(h) > 10 {
		return h[:10]
	}
	return h
}

func shortErr(err error) string {
	s := err.Error()
	if len(s) > 300 {
		s = s[:300]
	}
	return s
}
