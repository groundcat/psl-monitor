package checker

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"psl-monitor/internal/dnscheck"
	"psl-monitor/internal/securitydns"
	"psl-monitor/internal/store"
)

func (r *run) dnssecPhase(ctx context.Context, check func(context.Context, string) securitydns.DNSSEC) error {
	domains, err := r.c.Store.DNSSECDomains(ctx)
	if err != nil {
		return err
	}
	if len(domains) == 0 {
		return fmt.Errorf("no private targets to check")
	}
	r.phase("checking private registrable domains for DNSSEC")
	r.beginPhase(len(domains), false)
	w := newWriter(r.c.Store, r.logf)
	dnscheck.Runner(ctx, 4, domains, func(ctx context.Context, d store.DNSSECDomain) {
		v := check(ctx, d.Name)
		if ctx.Err() != nil {
			return
		}
		at := time.Now()
		w.put(func(tx *sql.Tx) error { return r.c.Store.SaveDNSSECTx(tx, r.id, d, v, at) })
		r.stat(v.Status, 1)
		if v.Status == securitydns.Unknown {
			r.rs.errs.Add(1)
		}
		r.rs.done.Add(1)
	})
	if err := w.close(); err != nil {
		return err
	}
	return ctx.Err()
}
