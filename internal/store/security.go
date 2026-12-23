package store

import (
	"context"
	"encoding/json"
	"time"

	"psl-monitor/internal/securitydns"
)

func (s *Store) SecurityNames(ctx context.Context) ([]string, error) {
	rows, err := s.R.QueryContext(ctx, `SELECT DISTINCT name FROM rules WHERE active=1 ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		names = append(names, name)
	}
	return names, rows.Err()
}

func (s *Store) SaveSecurity(ctx context.Context, id int64, name string, r securitydns.Result) error {
	b, err := json.Marshal(r.Verdicts)
	if err != nil {
		return err
	}
	_, err = s.W.ExecContext(ctx, `INSERT INTO security_checks VALUES(?,?,?,?,?)`, name, id, time.Now().Unix(), r.Query, string(b))
	return err
}

type SecurityCheck struct {
	securitydns.Result
	RunID                   int64
	Checked                 time.Time
	Blocked, Clean, Unknown []string
	Status                  string
}

func (c *SecurityCheck) decode(ts int64, raw string) error {
	if ts == 0 {
		c.Status = "unchecked"
		return nil
	}
	c.Checked = FromUnix(ts)
	if c.Query == securitydns.Skipped {
		c.Status = securitydns.Skipped
		return nil
	}
	if err := json.Unmarshal([]byte(raw), &c.Verdicts); err != nil {
		return err
	}
	for _, p := range securitydns.Providers {
		switch c.Verdicts[p.Name] {
		case securitydns.Blocked:
			c.Blocked = append(c.Blocked, p.Name)
		case securitydns.Clean:
			c.Clean = append(c.Clean, p.Name)
		default:
			c.Unknown = append(c.Unknown, p.Name)
		}
	}
	switch {
	case len(c.Blocked) >= 2:
		c.Status = "review"
	case len(c.Blocked) == 1:
		c.Status = "single"
	case len(c.Unknown) > 0:
		c.Status = securitydns.Unknown
	default:
		c.Status = securitydns.Clean
	}
	return nil
}

type SecurityDomain struct {
	Name  string
	Rules []SecurityRule
	SecurityCheck
}
type SecurityRule struct {
	Name, Raw, Section   string
	SecRequired          bool
	SecStatus, SecDetail string
	Target               int64
	PR                   int
}

// Latest observation per distinct DNS name. Wildcard and literal rules may
// share a lookup but retain their own provenance and target links.
func (s *Store) SecurityDomains(ctx context.Context, section string) ([]SecurityDomain, error) {
	rows, err := s.R.QueryContext(ctx, `SELECT r.name,r.raw,r.section,r.target_id,r.origin_pr,r.sec_required,r.sec_status,r.sec_detail,
 COALESCE(c.run_id,0),COALESCE(c.checked,0),COALESCE(c.query_type,''),COALESCE(c.verdicts,'')
 FROM rules r LEFT JOIN security_checks c ON c.name=r.name AND c.run_id=(SELECT MAX(run_id) FROM security_checks WHERE name=r.name)
 WHERE r.active=1 AND (?='' OR r.section=?) ORDER BY r.name,r.raw`, section, section)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SecurityDomain
	for rows.Next() {
		var d SecurityDomain
		var rule SecurityRule
		var ts int64
		var raw string
		if err := rows.Scan(&d.Name, &rule.Raw, &rule.Section, &rule.Target, &rule.PR, &rule.SecRequired, &rule.SecStatus, &rule.SecDetail, &d.RunID, &ts, &d.Query, &raw); err != nil {
			return nil, err
		}
		rule.Name = d.Name
		if len(out) == 0 || out[len(out)-1].Name != d.Name {
			if err := d.decode(ts, raw); err != nil {
				return nil, err
			}
			out = append(out, d)
		}
		last := &out[len(out)-1]
		last.Rules = append(last.Rules, rule)
	}
	return out, rows.Err()
}

func (s *Store) SecurityHistory(ctx context.Context, name string) ([]SecurityCheck, error) {
	rows, err := s.R.QueryContext(ctx, `SELECT run_id,checked,query_type,verdicts FROM security_checks WHERE name=? ORDER BY run_id DESC LIMIT 100`, name)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SecurityCheck
	for rows.Next() {
		var c SecurityCheck
		var ts int64
		var raw string
		if err := rows.Scan(&c.RunID, &ts, &c.Query, &raw); err != nil {
			return nil, err
		}
		if err := c.decode(ts, raw); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}
