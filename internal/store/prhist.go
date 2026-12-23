package store

import (
	"context"
	"database/sql"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Pull-request history of PSL rules, derived from the official git repository
// (psl_commits, rule_changes) and GitHub (gh_items, gh_mentions), plus the
// rules requested by currently open pull requests (pr_rules).
const prSchema = `
CREATE TABLE IF NOT EXISTS psl_commits (
	hash TEXT PRIMARY KEY,
	ts INTEGER NOT NULL,
	author TEXT NOT NULL DEFAULT '',
	subject TEXT NOT NULL DEFAULT '',
	pr INTEGER NOT NULL DEFAULT 0,
	bug INTEGER NOT NULL DEFAULT 0,
	seq INTEGER NOT NULL DEFAULT 0,
	size_total INTEGER NOT NULL DEFAULT -1,
	size_icann INTEGER NOT NULL DEFAULT -1,
	size_private INTEGER NOT NULL DEFAULT -1
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_psl_commits_pr ON psl_commits(pr);
CREATE TABLE IF NOT EXISTS rule_changes (
	id INTEGER PRIMARY KEY,
	rule TEXT NOT NULL,
	name TEXT NOT NULL,
	hash TEXT NOT NULL,
	ts INTEGER NOT NULL,
	change TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_rule_changes_rule ON rule_changes(rule, id);
CREATE INDEX IF NOT EXISTS idx_rule_changes_name ON rule_changes(name);
CREATE INDEX IF NOT EXISTS idx_rule_changes_hash ON rule_changes(hash);
CREATE TABLE IF NOT EXISTS gh_items (
	number INTEGER PRIMARY KEY,
	is_pr INTEGER NOT NULL DEFAULT 0,
	title TEXT NOT NULL DEFAULT '',
	state TEXT NOT NULL DEFAULT '',
	author TEXT NOT NULL DEFAULT '',
	created INTEGER NOT NULL DEFAULT 0,
	closed INTEGER NOT NULL DEFAULT 0,
	merged INTEGER NOT NULL DEFAULT 0,
	merged_by TEXT NOT NULL DEFAULT '',
	labels TEXT NOT NULL DEFAULT '',
	updated INTEGER NOT NULL DEFAULT 0,
	merger_checked INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_gh_items_state ON gh_items(is_pr, state);
CREATE TABLE IF NOT EXISTS gh_mentions (
	domain TEXT NOT NULL,
	number INTEGER NOT NULL,
	PRIMARY KEY(domain, number)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_gh_mentions_number ON gh_mentions(number);
CREATE TABLE IF NOT EXISTS pr_rules (
	number INTEGER NOT NULL,
	rule TEXT NOT NULL,
	name TEXT NOT NULL,
	reg TEXT NOT NULL DEFAULT '',
	section TEXT NOT NULL DEFAULT '',
	entity TEXT NOT NULL DEFAULT '',
	submitter TEXT NOT NULL DEFAULT '',
	change TEXT NOT NULL,
	PRIMARY KEY(number, rule)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_pr_rules_name ON pr_rules(name);
CREATE TABLE IF NOT EXISTS open_prs (
	number INTEGER PRIMARY KEY,
	head TEXT NOT NULL DEFAULT '',
	base TEXT NOT NULL DEFAULT '',
	error TEXT NOT NULL DEFAULT '',
	analyzed_at INTEGER NOT NULL DEFAULT 0
);
`

// rules.origin_*: the main-branch commit that most recently added the rule.
var prRuleCols = []struct{ col, def string }{
	{"origin_hash", "TEXT NOT NULL DEFAULT ''"},
	{"origin_ts", "INTEGER NOT NULL DEFAULT 0"},
	{"origin_pr", "INTEGER NOT NULL DEFAULT 0"},
	{"origin_bug", "INTEGER NOT NULL DEFAULT 0"},
	{"origin_author", "TEXT NOT NULL DEFAULT ''"},
	{"origin_subject", "TEXT NOT NULL DEFAULT ''"},
	{"touches", "INTEGER NOT NULL DEFAULT 0"},
}

// ---- ingest

// PSLCommit is a list-changing main-branch commit.
type PSLCommit struct {
	Hash, Author, Subject string
	TS                    time.Time
	PR, Bug               int
}

// RuleChangeRow is one rule's net change in a commit.
type RuleChangeRow struct {
	Rule, Name, Change string
}

// ResetPRHistory clears git-derived history (before a full rebuild).
func (s *Store) ResetPRHistory(ctx context.Context) error {
	return s.Tx(ctx, func(tx *sql.Tx) error {
		for _, q := range []string{`DELETE FROM rule_changes`, `DELETE FROM psl_commits`} {
			if _, err := tx.Exec(q); err != nil {
				return err
			}
		}
		return nil
	})
}

// HistoryWriter batches commit ingestion into transactions.
type HistoryWriter struct {
	s     *Store
	tx    *sql.Tx
	insC  *sql.Stmt
	insR  *sql.Stmt
	batch int
}

// NewHistoryWriter starts a batched ingest.
func (s *Store) NewHistoryWriter(ctx context.Context) (*HistoryWriter, error) {
	w := &HistoryWriter{s: s}
	return w, w.begin(ctx)
}

func (w *HistoryWriter) begin(ctx context.Context) error {
	tx, err := w.s.W.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	w.tx = tx
	// keep cached sizes when a commit is re-ingested
	// seq keeps git's first-parent order: several commits can share a timestamp
	if w.insC, err = tx.Prepare(`INSERT INTO psl_commits(hash,ts,author,subject,pr,bug,seq) VALUES(?,?,?,?,?,?,(SELECT COALESCE(MAX(seq),0)+1 FROM psl_commits))
		ON CONFLICT(hash) DO UPDATE SET ts=excluded.ts, author=excluded.author, subject=excluded.subject, pr=excluded.pr, bug=excluded.bug`); err != nil {
		tx.Rollback()
		return err
	}
	if w.insR, err = tx.Prepare(`INSERT INTO rule_changes(rule,name,hash,ts,change) VALUES(?,?,?,?,?)`); err != nil {
		tx.Rollback()
		return err
	}
	return nil
}

// Add stores one commit and its rule changes.
func (w *HistoryWriter) Add(ctx context.Context, c PSLCommit, ch []RuleChangeRow) error {
	if _, err := w.insC.Exec(c.Hash, c.TS.Unix(), c.Author, c.Subject, c.PR, c.Bug); err != nil {
		return err
	}
	for _, r := range ch {
		if _, err := w.insR.Exec(r.Rule, r.Name, c.Hash, c.TS.Unix(), r.Change); err != nil {
			return err
		}
	}
	w.batch += len(ch) + 1
	if w.batch >= 20000 {
		if err := w.tx.Commit(); err != nil {
			return err
		}
		w.batch = 0
		return w.begin(ctx)
	}
	return nil
}

// Close commits the last batch.
func (w *HistoryWriter) Close() error { return w.tx.Commit() }

// Abort rolls back the current batch.
func (w *HistoryWriter) Abort() { w.tx.Rollback() }

// RefreshRuleOrigins recomputes rules.origin_* and touches from rule_changes.
func (s *Store) RefreshRuleOrigins(ctx context.Context) error {
	return s.Tx(ctx, func(tx *sql.Tx) error {
		stmts := []string{
			`UPDATE rules SET origin_hash='', origin_ts=0, origin_pr=0, origin_bug=0, origin_author='', origin_subject='', touches=0`,
			`UPDATE rules SET origin_hash=c.hash, origin_ts=c.ts, origin_pr=c.pr, origin_bug=c.bug, origin_author=c.author, origin_subject=c.subject
				FROM (SELECT rule, MAX(id) AS id FROM rule_changes WHERE change='added' GROUP BY rule) la
				JOIN rule_changes rc ON rc.id=la.id JOIN psl_commits c ON c.hash=rc.hash
				WHERE la.rule=rules.raw`,
			`UPDATE rules SET touches=t.n FROM (SELECT rule, COUNT(DISTINCT hash) AS n FROM rule_changes GROUP BY rule) t WHERE t.rule=rules.raw`,
		}
		for _, q := range stmts {
			if _, err := tx.Exec(q); err != nil {
				return err
			}
		}
		return nil
	})
}

// GHItem is a cached GitHub pull request or issue.
type GHItem struct {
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
	Mentions []string // ASCII domain names
	// MergerKnown: MergedBy came from a source that reports the merger
	// (GraphQL or the single-PR REST endpoint), even if it is empty
	// (deleted account). The issues list API does not report it.
	MergerKnown bool
}

// SaveGHItems upserts items and replaces their mentions.
func (s *Store) SaveGHItems(ctx context.Context, items []GHItem) error {
	return s.Tx(ctx, func(tx *sql.Tx) error {
		up, err := tx.Prepare(`INSERT INTO gh_items(number,is_pr,title,state,author,created,closed,merged,merged_by,labels,updated,merger_checked) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
			ON CONFLICT(number) DO UPDATE SET is_pr=excluded.is_pr, title=excluded.title, state=excluded.state, author=excluded.author, created=excluded.created,
			closed=excluded.closed, merged=excluded.merged,
			merged_by=CASE WHEN excluded.merger_checked=1 THEN excluded.merged_by ELSE gh_items.merged_by END,
			merger_checked=MAX(gh_items.merger_checked, excluded.merger_checked),
			labels=excluded.labels, updated=excluded.updated`)
		if err != nil {
			return err
		}
		defer up.Close()
		delM, err := tx.Prepare(`DELETE FROM gh_mentions WHERE number=?`)
		if err != nil {
			return err
		}
		defer delM.Close()
		insM, err := tx.Prepare(`INSERT OR IGNORE INTO gh_mentions(domain,number) VALUES(?,?)`)
		if err != nil {
			return err
		}
		defer insM.Close()
		for _, it := range items {
			labels := ""
			if len(it.Labels) > 0 {
				labels = "," + strings.Join(it.Labels, ",") + ","
			}
			if _, err := up.Exec(it.Number, b2i(it.IsPR), it.Title, it.State, it.Author, Unix(it.Created), Unix(it.Closed), Unix(it.Merged), it.MergedBy, labels, Unix(it.Updated), b2i(it.MergerKnown)); err != nil {
				return err
			}
			if _, err := delM.Exec(it.Number); err != nil {
				return err
			}
			for _, d := range it.Mentions {
				if _, err := insM.Exec(d, it.Number); err != nil {
					return err
				}
			}
		}
		return nil
	})
}

// MergerPending returns merged PRs whose merger has not been looked up yet,
// PRs that originated active rules first, newest first.
func (s *Store) MergerPending(limit int) []int {
	rows, err := s.R.Query(`SELECT g.number FROM gh_items g WHERE g.is_pr=1 AND g.merged>0 AND g.merger_checked=0
		ORDER BY EXISTS(SELECT 1 FROM rules r WHERE r.origin_pr=g.number AND r.active=1) DESC, g.number DESC LIMIT ?`, limit)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []int
	for rows.Next() {
		var n int
		if rows.Scan(&n) == nil {
			out = append(out, n)
		}
	}
	return out
}

// SetMergers records looked-up mergers ("" = none reported, e.g. deleted account).
func (s *Store) SetMergers(ctx context.Context, m map[int]string) error {
	return s.Tx(ctx, func(tx *sql.Tx) error {
		for n, by := range m {
			if _, err := tx.Exec(`UPDATE gh_items SET merged_by=?, merger_checked=1 WHERE number=?`, by, n); err != nil {
				return err
			}
		}
		return nil
	})
}

// OpenPRNumbers returns cached open pull requests.
func (s *Store) OpenPRNumbers() []int {
	rows, err := s.R.Query(`SELECT number FROM gh_items WHERE is_pr=1 AND state='open' ORDER BY number`)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []int
	for rows.Next() {
		var n int
		if rows.Scan(&n) == nil {
			out = append(out, n)
		}
	}
	return out
}

// OpenPRHead returns the analysed head commit of an open PR.
func (s *Store) OpenPRHead(number int) (head, base string) {
	s.R.QueryRow(`SELECT head, base FROM open_prs WHERE number=?`, number).Scan(&head, &base)
	return
}

// PRRule is a rule requested by an open pull request.
type PRRule struct {
	Rule, Name, Reg, Section, Entity, Submitter, Change string
}

// SaveOpenPR stores the analysis of an open PR.
func (s *Store) SaveOpenPR(ctx context.Context, number int, head, base, errMsg string, rules []PRRule) error {
	return s.Tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.Exec(`INSERT INTO open_prs(number,head,base,error,analyzed_at) VALUES(?,?,?,?,?)
			ON CONFLICT(number) DO UPDATE SET head=excluded.head, base=excluded.base, error=excluded.error, analyzed_at=excluded.analyzed_at`,
			number, head, base, errMsg, time.Now().Unix()); err != nil {
			return err
		}
		if _, err := tx.Exec(`DELETE FROM pr_rules WHERE number=?`, number); err != nil {
			return err
		}
		for _, r := range rules {
			if _, err := tx.Exec(`INSERT OR REPLACE INTO pr_rules(number,rule,name,reg,section,entity,submitter,change) VALUES(?,?,?,?,?,?,?,?)`,
				number, r.Rule, r.Name, r.Reg, r.Section, r.Entity, r.Submitter, r.Change); err != nil {
				return err
			}
		}
		return nil
	})
}

// PruneOpenPRs drops analyses of PRs that are no longer open.
func (s *Store) PruneOpenPRs(ctx context.Context) error {
	return s.Tx(ctx, func(tx *sql.Tx) error {
		for _, q := range []string{
			`DELETE FROM pr_rules WHERE number NOT IN (SELECT number FROM gh_items WHERE is_pr=1 AND state='open')`,
			`DELETE FROM open_prs WHERE number NOT IN (SELECT number FROM gh_items WHERE is_pr=1 AND state='open')`,
		} {
			if _, err := tx.Exec(q); err != nil {
				return err
			}
		}
		return nil
	})
}

// ---- queries

// PRRow is one rule with its origin pull request (the PR page).
type PRRow struct {
	RuleID     int64
	Section    string
	Raw, UName string
	Entity     string
	Submitter  string
	Line       int
	TargetID   int64
	TargetName string
	Active     bool
	FirstSeen  time.Time

	OriginHash    string
	OriginTS      time.Time
	OriginPR      int
	OriginBug     int
	OriginAuthor  string // git commit author
	OriginSubject string
	Touches       int

	HasGH     bool
	Title     string
	State     string
	Requestor string
	Requested time.Time
	Merged    time.Time
	MergedBy  string
	Labels    []string
	// MergerChecked: the merger was looked up (empty MergedBy then means
	// GitHub reports none, e.g. a deleted account).
	MergerChecked bool
}

// MergeDate is the GitHub merge time, or the commit time on main.
func (r PRRow) MergeDate() time.Time {
	if !r.Merged.IsZero() {
		return r.Merged
	}
	return r.OriginTS
}

// RequestorOrAuthor prefers the GitHub requestor over the git author.
func (r PRRow) RequestorOrAuthor() string {
	if r.Requestor != "" {
		return r.Requestor
	}
	return r.OriginAuthor
}

// PRFilter selects rows for the PR page.
type PRFilter struct {
	Q          string // rule / entity / submitter / PR title
	Section    string
	PR         int
	Requestor  string
	MergedBy   string
	Label      string
	Origin     string // "pr" | "bug" | "none" | "gh" (PR with GitHub metadata)
	State      string // GitHub state of the origin PR
	ReqAfter   time.Time
	ReqBefore  time.Time
	MergeAfter time.Time
	MergeBefor time.Time
	MinTouches int
	Inactive   bool
	Sort       string
	Desc       bool
	Limit      int
	Offset     int
}

// PRFilterFromQuery parses URL query values.
func PRFilterFromQuery(get func(string) string) PRFilter {
	f := PRFilter{Q: strings.TrimSpace(get("q")), Section: get("section"), Requestor: strings.TrimSpace(get("requestor")), MergedBy: strings.TrimSpace(get("merger")),
		Label: get("label"), Origin: get("origin"), State: get("state"), Inactive: get("inactive") == "1", Sort: get("sort"), Desc: get("desc") == "1"}
	f.PR, _ = strconv.Atoi(strings.TrimPrefix(strings.TrimSpace(get("pr")), "#"))
	f.MinTouches, _ = strconv.Atoi(get("touches"))
	f.ReqAfter, f.ReqBefore = parseDate(get("req_after")), parseDate(get("req_before"))
	f.MergeAfter, f.MergeBefor = parseDate(get("merge_after")), parseDate(get("merge_before"))
	if d, err := strconv.Atoi(get("merged_within")); err == nil && d > 0 {
		f.MergeAfter = time.Now().Add(-time.Duration(d) * 24 * time.Hour)
	}
	return f
}

const prRowCols = `r.id, r.section, r.raw, r.uname, r.entity, r.submitter, r.line, r.target_id, COALESCE(t.name,''), r.active, r.first_seen,
	r.origin_hash, r.origin_ts, r.origin_pr, r.origin_bug, r.origin_author, r.origin_subject, r.touches,
	g.number IS NOT NULL, COALESCE(g.title,''), COALESCE(g.state,''), COALESCE(g.author,''), COALESCE(g.created,0), COALESCE(g.merged,0), COALESCE(g.merged_by,''), COALESCE(g.labels,''), COALESCE(g.merger_checked,0)`

const prFrom = ` FROM rules r LEFT JOIN targets t ON t.id=r.target_id LEFT JOIN gh_items g ON g.number=r.origin_pr AND r.origin_pr>0 `

// mergeTS is the merge time used for filtering/sorting.
const mergeTS = `CASE WHEN COALESCE(g.merged,0)>0 THEN g.merged ELSE r.origin_ts END`

func (f PRFilter) where() (string, []any) {
	w := []string{"1=1"}
	var a []any
	if !f.Inactive {
		w = append(w, "r.active=1")
	}
	if f.Q != "" {
		q := strings.ToLower(f.Q)
		switch {
		case strings.HasPrefix(q, "="):
			w, a = append(w, "(r.raw=? OR r.name=?)"), append(a, q[1:], q[1:])
		case strings.HasPrefix(q, "*."):
			w, a = append(w, "(r.name LIKE ? OR r.uname LIKE ?)"), append(a, "%"+q[1:], "%"+q[1:])
		default:
			lq := "%" + q + "%"
			w, a = append(w, "(r.name LIKE ? OR r.uname LIKE ? OR r.entity LIKE ? OR r.submitter LIKE ? OR g.title LIKE ? OR r.origin_subject LIKE ?)"),
				append(a, lq, lq, "%"+f.Q+"%", "%"+f.Q+"%", "%"+f.Q+"%", "%"+f.Q+"%")
		}
	}
	if f.Section != "" {
		w, a = append(w, "r.section=?"), append(a, f.Section)
	}
	if f.PR > 0 {
		w, a = append(w, "(r.origin_pr=? OR r.raw IN (SELECT rc.rule FROM rule_changes rc JOIN psl_commits c ON c.hash=rc.hash WHERE c.pr=?))"), append(a, f.PR, f.PR)
	}
	if f.Requestor != "" {
		w, a = append(w, "(g.author LIKE ? OR (g.author IS NULL AND r.origin_author LIKE ?))"), append(a, "%"+f.Requestor+"%", "%"+f.Requestor+"%")
	}
	if f.MergedBy != "" {
		w, a = append(w, "g.merged_by LIKE ?"), append(a, "%"+f.MergedBy+"%")
	}
	if f.Label != "" {
		w, a = append(w, "g.labels LIKE ?"), append(a, "%,"+f.Label+",%")
	}
	switch f.Origin {
	case "pr":
		w = append(w, "r.origin_pr>0")
	case "gh":
		w = append(w, "g.number IS NOT NULL")
	case "bug":
		w = append(w, "r.origin_pr=0 AND r.origin_bug>0")
	case "none":
		w = append(w, "r.origin_pr=0 AND r.origin_bug=0")
	case "unknown":
		w = append(w, "r.origin_hash=''")
	}
	if f.State != "" {
		w, a = append(w, "g.state=?"), append(a, f.State)
	}
	if !f.ReqAfter.IsZero() {
		w, a = append(w, "g.created>=?"), append(a, f.ReqAfter.Unix())
	}
	if !f.ReqBefore.IsZero() {
		w, a = append(w, "g.created>0 AND g.created<?"), append(a, f.ReqBefore.Unix())
	}
	if !f.MergeAfter.IsZero() {
		w, a = append(w, mergeTS+">=?"), append(a, f.MergeAfter.Unix())
	}
	if !f.MergeBefor.IsZero() {
		w, a = append(w, mergeTS+">0 AND "+mergeTS+"<?"), append(a, f.MergeBefor.Unix())
	}
	if f.MinTouches > 0 {
		w, a = append(w, "r.touches>=?"), append(a, f.MinTouches)
	}
	return strings.Join(w, " AND "), a
}

var prSortCols = map[string]string{
	"section": "r.section, r.line", "rule": "r.name", "entity": "r.entity, r.line", "line": "r.line",
	"pr": "CASE WHEN r.origin_pr=0 THEN 1 ELSE 0 END, r.origin_pr", "requestor": "COALESCE(g.author, r.origin_author)",
	"requested": "COALESCE(g.created,0)", "merged": mergeTS, "merger": "COALESCE(g.merged_by,'')", "touches": "r.touches",
}

// SearchPRRows returns matching rows and the total count.
func (s *Store) SearchPRRows(f PRFilter) ([]PRRow, int, error) {
	w, a := f.where()
	var total int
	if err := s.R.QueryRow(`SELECT COUNT(*)`+prFrom+` WHERE `+w, a...).Scan(&total); err != nil {
		return nil, 0, err
	}
	order, ok := prSortCols[f.Sort]
	if !ok {
		order = mergeTS
		f.Desc = !f.Desc
	}
	dir := ""
	if f.Desc {
		dir = " DESC"
	}
	if f.Limit <= 0 {
		f.Limit = 100
	}
	rows, err := s.R.Query(`SELECT `+prRowCols+prFrom+` WHERE `+w+` ORDER BY `+order+dir+`, r.id LIMIT ? OFFSET ?`, append(a, f.Limit, f.Offset)...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var out []PRRow
	for rows.Next() {
		var r PRRow
		var active, hasGH, mchk int
		var fs, ots, req, mer int64
		var labels string
		if err := rows.Scan(&r.RuleID, &r.Section, &r.Raw, &r.UName, &r.Entity, &r.Submitter, &r.Line, &r.TargetID, &r.TargetName, &active, &fs,
			&r.OriginHash, &ots, &r.OriginPR, &r.OriginBug, &r.OriginAuthor, &r.OriginSubject, &r.Touches,
			&hasGH, &r.Title, &r.State, &r.Requestor, &req, &mer, &r.MergedBy, &labels, &mchk); err != nil {
			return nil, 0, err
		}
		r.Active, r.HasGH, r.MergerChecked = active == 1, hasGH == 1, mchk == 1
		r.FirstSeen, r.OriginTS, r.Requested, r.Merged = FromUnix(fs), FromUnix(ots), FromUnix(req), FromUnix(mer)
		r.Labels = splitLabels(labels)
		out = append(out, r)
	}
	return out, total, rows.Err()
}

func splitLabels(s string) []string {
	s = strings.Trim(s, ",")
	if s == "" {
		return nil
	}
	return strings.Split(s, ",")
}

// TakeoverCandidate compares a rule's most recent addition to its target's
// current registration. A not_found result can retain an old creation date.
type TakeoverCandidate struct {
	PRRow
	Created, Checked  time.Time
	Source, Registrar string
	GapDays           int
}

func (s *Store) TakeoverCandidates(ctx context.Context, section, search string) ([]TakeoverCandidate, error) {
	where, args := (PRFilter{Section: section, Q: search}).where()
	// Use UTC calendar days: WHOIS often omits the time of day.
	const gap = `(t.rdap_created / 86400 - (` + mergeTS + `) / 86400)`
	rows, err := s.R.QueryContext(ctx, `SELECT r.raw,r.section,r.entity,t.id,t.name,t.rdap_created,t.rdap_checked_at,t.rdap_source,t.rdap_registrar,
		r.origin_hash,r.origin_ts,r.origin_pr,r.origin_bug,r.origin_subject,r.origin_author,
		COALESCE(g.title,''),COALESCE(g.author,''),COALESCE(g.created,0),COALESCE(g.merged,0),COALESCE(g.merged_by,''),COALESCE(g.labels,''),`+gap+
		prFrom+` WHERE `+where+` AND t.active=1 AND instr(t.name,'.')>0
		AND t.rdap_result='found' AND t.rdap_created>0
		AND (`+mergeTS+`)>0 AND `+gap+`>0 ORDER BY t.rdap_created DESC,t.name,r.id`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TakeoverCandidate
	for rows.Next() {
		var c TakeoverCandidate
		var created, checked, origin, requested, merged int64
		var labels string
		if err := rows.Scan(&c.Raw, &c.Section, &c.Entity, &c.TargetID, &c.TargetName, &created, &checked, &c.Source, &c.Registrar,
			&c.OriginHash, &origin, &c.OriginPR, &c.OriginBug, &c.OriginSubject, &c.OriginAuthor,
			&c.Title, &c.Requestor, &requested, &merged, &c.MergedBy, &labels, &c.GapDays); err != nil {
			return nil, err
		}
		c.Created, c.Checked = FromUnix(created), FromUnix(checked)
		c.OriginTS, c.Requested, c.Merged = FromUnix(origin), FromUnix(requested), FromUnix(merged)
		c.Labels = splitLabels(labels)
		out = append(out, c)
	}
	return out, rows.Err()
}

// GHLabels returns all labels seen on cached items.
func (s *Store) GHLabels() []string {
	rows, err := s.R.Query(`SELECT labels FROM gh_items WHERE labels<>''`)
	if err != nil {
		return nil
	}
	defer rows.Close()
	seen := map[string]bool{}
	var out []string
	for rows.Next() {
		var l string
		rows.Scan(&l)
		for _, x := range splitLabels(l) {
			if !seen[x] {
				seen[x] = true
				out = append(out, x)
			}
		}
	}
	sortStrings(out)
	return out
}

// GetGHItem returns a cached item.
func (s *Store) GetGHItem(number int) (GHItem, bool) {
	var it GHItem
	var isPR int
	var cr, cl, me, up int64
	var labels string
	err := s.R.QueryRow(`SELECT number,is_pr,title,state,author,created,closed,merged,merged_by,labels,updated FROM gh_items WHERE number=?`, number).
		Scan(&it.Number, &isPR, &it.Title, &it.State, &it.Author, &cr, &cl, &me, &it.MergedBy, &labels, &up)
	if err != nil {
		return GHItem{}, false
	}
	it.IsPR = isPR == 1
	it.Created, it.Closed, it.Merged, it.Updated = FromUnix(cr), FromUnix(cl), FromUnix(me), FromUnix(up)
	it.Labels = splitLabels(labels)
	return it, true
}

// HistoryEntry is one commit that changed a rule.
type HistoryEntry struct {
	Rule, Change, Hash, Author, Subject string
	TS                                  time.Time
	PR, Bug                             int
	Title, State, Requestor             string
}

// RuleHistory returns every main-branch commit that changed the given rules
// (oldest first).
func (s *Store) RuleHistory(rules []string) []HistoryEntry {
	if len(rules) == 0 {
		return nil
	}
	ph := strings.TrimSuffix(strings.Repeat("?,", len(rules)), ",")
	args := make([]any, len(rules))
	for i, r := range rules {
		args[i] = r
	}
	rows, err := s.R.Query(`SELECT rc.rule, rc.change, c.hash, c.author, c.subject, c.ts, c.pr, c.bug, COALESCE(g.title,''), COALESCE(g.state,''), COALESCE(g.author,'')
		FROM rule_changes rc JOIN psl_commits c ON c.hash=rc.hash LEFT JOIN gh_items g ON g.number=c.pr AND c.pr>0
		WHERE rc.rule IN (`+ph+`) ORDER BY rc.id`, args...)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []HistoryEntry
	for rows.Next() {
		var e HistoryEntry
		var ts int64
		if rows.Scan(&e.Rule, &e.Change, &e.Hash, &e.Author, &e.Subject, &ts, &e.PR, &e.Bug, &e.Title, &e.State, &e.Requestor) == nil {
			e.TS = FromUnix(ts)
			out = append(out, e)
		}
	}
	return out
}

// RequestedRules returns the rules a pull request adds/removes: from the
// open-PR analysis, or from main-branch commits for merged PRs.
func (s *Store) RequestedRules(number int) []PRRule {
	var out []PRRule
	rows, err := s.R.Query(`SELECT rule,name,reg,section,entity,submitter,change FROM pr_rules WHERE number=? ORDER BY section, rule`, number)
	if err == nil {
		for rows.Next() {
			var r PRRule
			if rows.Scan(&r.Rule, &r.Name, &r.Reg, &r.Section, &r.Entity, &r.Submitter, &r.Change) == nil {
				out = append(out, r)
			}
		}
		rows.Close()
	}
	if len(out) > 0 {
		return out
	}
	rows, err = s.R.Query(`SELECT rc.rule, rc.name, rc.change, COALESCE(r.section,''), COALESCE(r.entity,''), COALESCE(r.submitter,''), COALESCE(t.name,'')
		FROM rule_changes rc JOIN psl_commits c ON c.hash=rc.hash
		LEFT JOIN rules r ON r.raw=rc.rule LEFT JOIN targets t ON t.id=r.target_id
		WHERE c.pr=? GROUP BY rc.rule ORDER BY rc.id`, number)
	if err != nil {
		return nil
	}
	defer rows.Close()
	for rows.Next() {
		var r PRRule
		if rows.Scan(&r.Rule, &r.Name, &r.Change, &r.Section, &r.Entity, &r.Submitter, &r.Reg) == nil {
			out = append(out, r)
		}
	}
	return out
}

// Match is a past (or other open) PR / issue related to a requested domain.
type Match struct {
	Number   int
	Bug      int // Bugzilla bug (no GitHub number)
	IsPR     bool
	Title    string
	State    string
	Author   string
	Date     time.Time
	Relation []string
	Exact    bool // matched the requested name itself (not only its registrable domain)
}

// Matches finds earlier PRs, issues and Bugzilla bugs related to a requested
// name: commits that changed a rule for the same name or the same
// registrable domain, and PRs/issues whose title or body mention either.
// The PR itself (self) is excluded.
func (s *Store) Matches(name, reg string, self, limit int) []Match {
	byKey := map[string]*Match{}
	var order []string
	add := func(key string, m Match, rel string) {
		if x, ok := byKey[key]; ok {
			for _, r := range x.Relation {
				if r == rel {
					return
				}
			}
			x.Relation = append(x.Relation, rel)
			x.Exact = x.Exact || m.Exact
			return
		}
		m.Relation = []string{rel}
		byKey[key] = &m
		order = append(order, key)
	}
	names := []string{name}
	if reg != "" && reg != name {
		names = append(names, reg)
	}
	for _, n := range names {
		exact := n == name
		// git history: rules for this name (normal, wildcard, exception)
		rows, err := s.R.Query(`SELECT DISTINCT c.pr, c.bug, c.subject, c.ts, c.author, rc.change, rc.rule, COALESCE(g.title,''), COALESCE(g.state,''), COALESCE(g.author,''), COALESCE(g.created,0)
			FROM rule_changes rc JOIN psl_commits c ON c.hash=rc.hash LEFT JOIN gh_items g ON g.number=c.pr AND c.pr>0
			WHERE rc.name=? OR (? AND rc.name LIKE ?) ORDER BY rc.id DESC LIMIT 200`, n, b2i(!exact), "%."+n)
		if err == nil {
			for rows.Next() {
				var pr, bug int
				var subj, author, change, rule, title, state, gAuthor string
				var ts, created int64
				if rows.Scan(&pr, &bug, &subj, &ts, &author, &change, &rule, &title, &state, &gAuthor, &created) != nil || (pr == self && pr != 0) {
					continue
				}
				m := Match{Number: pr, Bug: bug, IsPR: pr > 0, Title: orStr(title, subj), State: orStr(state, "merged"), Author: orStr(gAuthor, author), Date: FromUnix(ts), Exact: exact}
				if created > 0 {
					m.Date = FromUnix(created)
				}
				key := "c:" + subj + strconv.FormatInt(ts, 10)
				if pr > 0 {
					key = "n:" + strconv.Itoa(pr)
				} else if bug > 0 {
					key = "b:" + strconv.Itoa(bug)
				}
				add(key, m, change+" "+rule)
			}
			rows.Close()
		}
		// GitHub mentions: the name itself; for the registrable domain also
		// any of its subdomains (e.g. other services of the same operator)
		rows, err = s.R.Query(`SELECT g.number, g.is_pr, g.title, g.state, g.author, g.created, m.domain FROM gh_mentions m JOIN gh_items g ON g.number=m.number
			WHERE (m.domain=? OR (? AND m.domain LIKE ?)) AND g.number<>? ORDER BY g.number DESC LIMIT 200`, n, b2i(!exact), "%."+n, self)
		if err == nil {
			for rows.Next() {
				var num, isPR int
				var title, state, author, dom string
				var created int64
				if rows.Scan(&num, &isPR, &title, &state, &author, &created, &dom) != nil {
					continue
				}
				add("n:"+strconv.Itoa(num), Match{Number: num, IsPR: isPR == 1, Title: title, State: state, Author: author, Date: FromUnix(created), Exact: exact}, "mentions "+dom)
			}
			rows.Close()
		}
		// other open PRs requesting the same name
		rows, err = s.R.Query(`SELECT p.number, p.change, p.rule, COALESCE(g.title,''), COALESCE(g.author,''), COALESCE(g.created,0) FROM pr_rules p LEFT JOIN gh_items g ON g.number=p.number
			WHERE (p.name=? OR p.reg=?) AND p.number<>?`, n, n, self)
		if err == nil {
			for rows.Next() {
				var num int
				var change, rule, title, author string
				var created int64
				if rows.Scan(&num, &change, &rule, &title, &author, &created) != nil {
					continue
				}
				add("n:"+strconv.Itoa(num), Match{Number: num, IsPR: true, Title: title, State: "open", Author: author, Date: FromUnix(created), Exact: exact}, "open PR "+change+"s "+rule)
			}
			rows.Close()
		}
	}
	out := make([]Match, 0, len(order))
	for _, k := range order {
		out = append(out, *byKey[k])
	}
	// exact matches first, newest first
	sortMatches(out)
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

func orStr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// OpenPR is an open pull request with its requested rules.
type OpenPR struct {
	GHItem
	Head, Base, Error string
	Rules             int
	Analyzed          bool
}

// ListOpenPRs returns open pull requests (newest first).
func (s *Store) ListOpenPRs() []OpenPR {
	rows, err := s.R.Query(`SELECT g.number, g.title, g.author, g.created, g.labels, COALESCE(o.head,''), COALESCE(o.base,''), COALESCE(o.error,''), o.number IS NOT NULL,
		(SELECT COUNT(*) FROM pr_rules p WHERE p.number=g.number)
		FROM gh_items g LEFT JOIN open_prs o ON o.number=g.number WHERE g.is_pr=1 AND g.state='open' ORDER BY g.number DESC`)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []OpenPR
	for rows.Next() {
		var p OpenPR
		var cr int64
		var labels string
		var analyzed int
		if rows.Scan(&p.Number, &p.Title, &p.Author, &cr, &labels, &p.Head, &p.Base, &p.Error, &analyzed, &p.Rules) == nil {
			p.IsPR, p.State, p.Created, p.Labels, p.Analyzed = true, "open", FromUnix(cr), splitLabels(labels), analyzed == 1
			out = append(out, p)
		}
	}
	return out
}

// PRHistStats summarises the cached history.
type PRHistStats struct {
	Commits, Changes, PRs, Issues, Open, Mentions, RulesWithPR, Rules int
	MergerPending                                                     int // merged PRs whose merger is not known yet
}

func (s *Store) PRHistStats() PRHistStats {
	var st PRHistStats
	s.R.QueryRow(`SELECT COUNT(*) FROM psl_commits`).Scan(&st.Commits)
	s.R.QueryRow(`SELECT COUNT(*) FROM rule_changes`).Scan(&st.Changes)
	s.R.QueryRow(`SELECT COALESCE(SUM(is_pr=1),0), COALESCE(SUM(is_pr=0),0), COALESCE(SUM(is_pr=1 AND state='open'),0) FROM gh_items`).Scan(&st.PRs, &st.Issues, &st.Open)
	s.R.QueryRow(`SELECT COUNT(*) FROM gh_mentions`).Scan(&st.Mentions)
	s.R.QueryRow(`SELECT COUNT(*) FROM gh_items WHERE is_pr=1 AND merged>0 AND merger_checked=0`).Scan(&st.MergerPending)
	s.R.QueryRow(`SELECT COALESCE(SUM(origin_pr>0),0), COUNT(*) FROM rules WHERE active=1`).Scan(&st.RulesWithPR, &st.Rules)
	return st
}

func sortStrings(s []string) { sort.Strings(s) }

func sortMatches(m []Match) {
	sort.SliceStable(m, func(i, j int) bool {
		if m[i].Exact != m[j].Exact {
			return m[i].Exact
		}
		return m[i].Date.After(m[j].Date)
	})
}

// ---- list size over time

// UnsizedCommits returns list-changing commits whose size is not cached.
func (s *Store) UnsizedCommits() []string {
	rows, err := s.R.Query(`SELECT hash FROM psl_commits WHERE size_total<0 ORDER BY ts`)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var h string
		if rows.Scan(&h) == nil {
			out = append(out, h)
		}
	}
	return out
}

// CommitSize is a cached list size; ICANN/Private are -1 before the split.
type CommitSize struct {
	Total, ICANN, Private int
}

// SaveSizes caches list sizes per commit.
func (s *Store) SaveSizes(ctx context.Context, m map[string]CommitSize) error {
	return s.Tx(ctx, func(tx *sql.Tx) error {
		st, err := tx.Prepare(`UPDATE psl_commits SET size_total=?, size_icann=?, size_private=? WHERE hash=?`)
		if err != nil {
			return err
		}
		defer st.Close()
		for h, z := range m {
			if _, err := st.Exec(z.Total, z.ICANN, z.Private, h); err != nil {
				return err
			}
		}
		return nil
	})
}

// SizePoint is the list size at the end of a period.
type SizePoint struct {
	Period  string    // e.g. "2026-12" or "2026"
	TS      time.Time // last list change in the period
	Total   int
	ICANN   int // -1 before the 2012 section split
	Private int
	Commits int // list-changing commits in the period
}

// SizeSeries returns the list size at the end of each period ("month" or
// "year") from since on (zero = all history). Periods without changes are
// filled with the previous size, so the series is continuous up to now.
func (s *Store) SizeSeries(period string, since, now time.Time) []SizePoint {
	fmtStr := "%Y"
	if period == "month" {
		fmtStr = "%Y-%m"
	}
	rows, err := s.R.Query(`SELECT strftime('` + fmtStr + `', ts, 'unixepoch') AS p, ts, size_total, size_icann, size_private,
			COUNT(*) OVER (PARTITION BY strftime('` + fmtStr + `', ts, 'unixepoch'))
		FROM psl_commits WHERE size_total>0 ORDER BY ts, seq`)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var all []SizePoint
	for rows.Next() {
		var p SizePoint
		var ts int64
		if rows.Scan(&p.Period, &ts, &p.Total, &p.ICANN, &p.Private, &p.Commits) != nil {
			continue
		}
		p.TS = FromUnix(ts)
		if n := len(all); n > 0 && all[n-1].Period == p.Period {
			all[n-1] = p // keep the last commit of the period
		} else {
			all = append(all, p)
		}
	}
	if len(all) == 0 {
		return nil
	}
	// continuous periods from the first change (or since) to now
	next := func(t time.Time) time.Time {
		if period == "month" {
			return t.AddDate(0, 1, 0)
		}
		return t.AddDate(1, 0, 0)
	}
	start := func(t time.Time) time.Time {
		t = t.UTC()
		if period == "month" {
			return time.Date(t.Year(), t.Month(), 1, 0, 0, 0, 0, time.UTC)
		}
		return time.Date(t.Year(), 1, 1, 0, 0, 0, 0, time.UTC)
	}
	label := func(t time.Time) string {
		if period == "month" {
			return t.Format("2006-01")
		}
		return t.Format("2006")
	}
	first := start(all[0].TS)
	if !since.IsZero() && start(since).After(first) {
		first = start(since)
	}
	var out []SizePoint
	i := 0
	var cur SizePoint
	have := false
	for t := start(all[0].TS); !t.After(start(now)); t = next(t) {
		lb := label(t)
		p := SizePoint{Period: lb}
		if i < len(all) && all[i].Period == lb {
			cur, have = all[i], true
			p = all[i]
			i++
		} else if have {
			p.Total, p.ICANN, p.Private, p.TS = cur.Total, cur.ICANN, cur.Private, cur.TS
		}
		if have && !t.Before(first) {
			out = append(out, p)
		}
	}
	return out
}

// SizeBefore returns the list size at the end of the bucket before the
// given one ("" period label), or 0 if there is none.
func (s *Store) SizeBefore(label, period string) int {
	var start time.Time
	var err error
	if period == "month" {
		start, err = time.Parse("2006-01", label)
	} else {
		start, err = time.Parse("2006", label)
	}
	if err != nil {
		return 0
	}
	var n int
	s.R.QueryRow(`SELECT size_total FROM psl_commits WHERE size_total>0 AND ts<? ORDER BY ts DESC, seq DESC LIMIT 1`, start.Unix()).Scan(&n)
	return n
}
