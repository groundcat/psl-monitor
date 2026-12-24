// Package publicmcp exposes cached public monitoring data, never the admin UI.
package publicmcp

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"
)

// Only these identifiers may appear in generated SQL, including WHERE, GROUP
// BY and ORDER BY. A new database column or event type stays private by default.
type dataset struct {
	Columns     []string `json:"columns"`
	Order       string   `json:"default_order"`
	Description string   `json:"description"`
}

var catalog = map[string]dataset{
	"targets": {strings.Fields(`id section name uname suffix tld entity rule_count active first_seen removed_at
 dns_state dns_status ns_baseline ns_baseline_at ns_previous ns_current ns_last_ok_at missing_days missing_since changed_days changed_since neg_days last_day inconsistent dns_checked_at parked_ns
 rdap_result rdap_source rdap_created rdap_expires rdap_prev_created rdap_last_changed rdap_statuses rdap_registrar rdap_ns rdap_ever_found rdap_checked_at
 txt_checked txt_missing sec_failing flags flag_types severity flagged_since`), "id", "Monitoring targets. Private names are registrable domains. active=1 for current entries. Severity 0 ok to 5 critical."},
	"rules":           {strings.Fields(`id section raw name uname kind entity line target_id active first_seen removed_at exempt keep_txt sec_required sec_status sec_expires sec_checked_at txt_status txt_prs txt_checked_at origin_hash origin_ts origin_pr origin_bug touches`), "id", "PSL rules including wildcards, TXT and security.txt status. Link target_id to targets.id and origin_pr to gh_items.number."},
	"events":          {strings.Fields("id ts run_id target_id type from_val to_val detail"), "id DESC", "Public monitor transitions only."},
	"snapshots":       {strings.Fields("id version commit_hash sha256 fetched_at rules_icann rules_private targets_icann targets_private added removed"), "id DESC", "PSL snapshots and rule diffs."},
	"runs":            {strings.Fields("id kind status snapshot_id started_at finished_at total done errors"), "id DESC", "Scan progress and totals, excluding reports."},
	"run_results":     {strings.Fields("run_id target_id dns_status dns_state ns rdap_result rdap_expires rdap_created txt_missing severity flag_types"), "run_id DESC,target_id", "Historical target observations."},
	"dnssec_checks":   {strings.Fields("target_id run_id checked status resolver ds dnskeys"), "target_id,run_id DESC", "Private registrable domain DNSSEC observations."},
	"security_checks": {strings.Fields("name run_id checked query_type verdicts"), "name,run_id DESC", "Security DNS checks. verdicts is a JSON string keyed by provider."},
	"psl_commits":     {strings.Fields("hash ts subject pr bug seq size_total size_icann size_private"), "seq DESC", "Public list changes and historical sizes. Negative sizes are unavailable."},
	"rule_changes":    {strings.Fields("id rule name hash ts change"), "id DESC", "Main branch changes by rule and commit hash."},
	"gh_items":        {strings.Fields("number is_pr title state created closed merged labels updated"), "number DESC", "Public PSL GitHub issues and pull requests."},
	"pr_rules":        {strings.Fields("number rule name reg section entity change"), "number DESC,rule", "Requested rule changes in open pull requests."},
	"gh_mentions":     {strings.Fields("domain number"), "domain,number", "Domain references in public issue and PR text."},
	"open_prs":        {strings.Fields("number head base analyzed_at"), "number DESC", "Analysed pull request revisions."},
}

type filter struct {
	Field string `json:"field"`
	Op    string `json:"op" jsonschema:"eq, ne, lt, le, gt, ge, or contains (literal substring)"`
	Value string `json:"value" jsonschema:"Text or a number expressed as a string"`
}

type query struct {
	Dataset string   `json:"dataset" jsonschema:"Dataset name from list_datasets"`
	Columns []string `json:"columns,omitempty" jsonschema:"Fields to return. Defaults to all public fields."`
	Filters []filter `json:"filters,omitempty" jsonschema:"Up to eight conditions combined with AND"`
	Count   bool     `json:"count,omitempty" jsonschema:"Return a count instead of records"`
	GroupBy string   `json:"group_by,omitempty" jsonschema:"Count matching rows per distinct value of this field"`
	Sort    string   `json:"sort,omitempty" jsonschema:"Field to sort by, or count for grouped counts"`
	Desc    bool     `json:"desc,omitempty"`
	Limit   int      `json:"limit,omitempty" jsonschema:"Rows per page, default 50, maximum 100"`
	Offset  int      `json:"offset,omitempty" jsonschema:"Zero based starting row"`
}

type page struct {
	Rows []map[string]any `json:"rows"`
	Next *int             `json:"next_offset,omitempty"`
}

var ops = map[string]string{"eq": "=", "ne": "<>", "lt": "<", "le": "<=", "gt": ">", "ge": ">="}

func (q query) run(ctx context.Context, db *sql.DB) (page, error) {
	d, ok := catalog[q.Dataset]
	if !ok {
		return page{}, errors.New("unknown dataset; call list_datasets")
	}
	if q.Limit == 0 {
		q.Limit = 50
	}
	if q.Limit < 1 || q.Limit > 100 || q.Offset < 0 || q.Offset > 10_000_000 || len(q.Filters) > 8 {
		return page{}, errors.New("invalid limit, offset or filter count")
	}
	valid := func(field string) bool { return slices.Contains(d.Columns, field) }
	cols := q.Columns
	if len(cols) == 0 {
		cols = d.Columns
	}
	for i, col := range cols {
		if !valid(col) || slices.Contains(cols[:i], col) {
			return page{}, errors.New("unknown or duplicate column")
		}
	}
	where := []string{"1=1"}
	switch q.Dataset {
	case "events":
		where = append(where, `type IN ('dns_state','rdap_created_changed','rdap_expiry_changed','rdap_result','psl_txt','security_txt','dnssec','rule_added','rule_removed')`)
	case "runs":
		where = append(where, `kind IN ('dns_private','dns_icann','rdap','txt','sectxt','security','dnssec','prhist','sync','recheck')`)
	}
	var args []any
	for _, f := range q.Filters {
		if !valid(f.Field) {
			return page{}, errors.New("unknown filter field")
		}
		if f.Op == "contains" {
			where = append(where, "instr(lower("+f.Field+"),lower(?))>0")
		} else if op, ok := ops[f.Op]; ok {
			where = append(where, f.Field+op+"?")
		} else {
			return page{}, errors.New("unknown comparison")
		}
		args = append(args, f.Value)
	}
	selection, group, order := strings.Join(cols, ","), "", d.Order
	if q.Count || q.GroupBy != "" {
		if len(q.Columns) > 0 {
			return page{}, errors.New("omit columns for counts")
		}
		selection, order = "COUNT(*) AS count", "count"
		if q.GroupBy != "" {
			if !valid(q.GroupBy) {
				return page{}, errors.New("unknown group field")
			}
			selection = q.GroupBy + "," + selection
			group = " GROUP BY " + q.GroupBy
			order = "count DESC," + q.GroupBy
		}
		if q.Sort != "" && q.Sort != "count" && q.Sort != q.GroupBy {
			return page{}, errors.New("sort by count or the group field")
		}
	} else if q.Sort != "" && !valid(q.Sort) {
		return page{}, errors.New("unknown sort field")
	}
	if q.Sort != "" {
		dir := " ASC"
		if q.Desc {
			dir = " DESC"
		}
		order = q.Sort + dir + "," + order
	}
	stmt := "SELECT " + selection + " FROM " + q.Dataset + " WHERE " + strings.Join(where, " AND ") + group + " ORDER BY " + order + " LIMIT ? OFFSET ?"
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	failed := errors.New("query unavailable or timed out; narrow the filters")
	rows, err := db.QueryContext(ctx, stmt, append(args, q.Limit+1, q.Offset)...)
	if err != nil {
		return page{}, failed
	}
	defer rows.Close()
	names, err := rows.Columns()
	if err != nil {
		return page{}, failed
	}
	result := page{Rows: []map[string]any{}}
	budget := 256 << 10
	for rows.Next() {
		values := make([]any, len(names))
		ptrs := make([]any, len(names))
		for i := range values {
			ptrs[i] = &values[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			return page{}, failed
		}
		row := map[string]any{}
		for i, name := range names {
			row[name] = values[i]
		}
		b, err := json.Marshal(row)
		if err != nil {
			return page{}, failed
		}
		budget -= len(b) + 1
		if len(result.Rows) == q.Limit || budget < 0 {
			if len(result.Rows) == 0 {
				return page{}, errors.New("row too large; select fewer columns")
			}
			next := q.Offset + len(result.Rows)
			result.Next = &next
			break
		}
		result.Rows = append(result.Rows, row)
	}
	if rows.Err() != nil {
		return page{}, failed
	}
	return result, nil
}
