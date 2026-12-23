package store

import (
	"context"
	"database/sql"
	"time"

	"psl-monitor/internal/securitydns"
)

type DNSSECDomain struct {
	ID, RunID                   int64
	Name, UName, Entity, Suffix string
	Rules                       int
	Checked                     time.Time
	securitydns.DNSSEC
}

// Targets already group private rules by ICANN suffix + one label. Keep the
// left join so even a newly synced domain is visible before its first scan.
func (s *Store) DNSSECDomains(ctx context.Context) ([]DNSSECDomain, error) {
	rows, err := s.R.QueryContext(ctx, `SELECT t.id,t.name,t.uname,t.entity,t.suffix,t.rule_count,
 COALESCE(c.run_id,0),COALESCE(c.checked,0),COALESCE(c.status,'unchecked'),
 COALESCE(c.resolver,''),COALESCE(c.ds,-1),COALESCE(c.dnskeys,-1)
 FROM targets t LEFT JOIN dnssec_checks c ON c.target_id=t.id AND c.run_id=(
 SELECT MAX(run_id) FROM dnssec_checks WHERE target_id=t.id)
 WHERE t.section='private' AND t.active=1 ORDER BY t.name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var domains []DNSSECDomain
	for rows.Next() {
		var d DNSSECDomain
		var ts int64
		if err := rows.Scan(&d.ID, &d.Name, &d.UName, &d.Entity, &d.Suffix, &d.Rules, &d.RunID, &ts, &d.Status, &d.Resolver, &d.DS, &d.Keys); err != nil {
			return nil, err
		}
		d.Checked = FromUnix(ts)
		domains = append(domains, d)
	}
	return domains, rows.Err()
}

func (s *Store) SaveDNSSECTx(tx *sql.Tx, runID int64, d DNSSECDomain, v securitydns.DNSSEC, at time.Time) error {
	_, err := tx.Exec(`INSERT INTO dnssec_checks(target_id,run_id,checked,status,resolver,ds,dnskeys) VALUES(?,?,?,?,?,?,?)`, d.ID, runID, at.Unix(), v.Status, v.Resolver, v.DS, v.Keys)
	if err == nil && d.Status != "unchecked" && d.Status != v.Status {
		err = s.AddEventTx(tx, runID, d.ID, "dnssec", d.Status, v.Status, v.Resolver)
	}
	return err
}
