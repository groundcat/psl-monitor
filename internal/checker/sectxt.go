package checker

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"strings"
	"time"

	"psl-monitor/internal/dnscheck"
	"psl-monitor/internal/psl"
	"psl-monitor/internal/sectxt"
	"psl-monitor/internal/store"
)

// SecTxtUserAgent identifies the scanner to suffix operators.
const SecTxtUserAgent = "psl-monitor security.txt check (+https://github.com/groundcat/psl-monitor)"

// SecTxtClient builds the HTTP client used for security.txt scans. Tests
// replace it to reach local TLS servers.
var SecTxtClient = func(timeout time.Duration) *http.Client {
	return sectxt.NewClient(timeout, SecTxtUserAgent)
}

// secTxtPhase fetches https://<rule>/.well-known/security.txt for every
// private rule that is required to publish one (added on/after the
// requirement's effective date). Wildcard rules are checked at their base
// name, as the PSL validator does. Exempt rules are not fetched.
func (r *run) secTxtPhase(ctx context.Context, only []*store.Target, sub bool) error {
	cfg := r.c.Config()
	rules, err := r.c.Store.SecRequiredRules()
	if err != nil {
		return err
	}
	if only != nil {
		ids := map[int64]bool{}
		for _, t := range only {
			ids[t.ID] = true
		}
		var f []store.Rule
		for _, ru := range rules {
			if ids[ru.TargetID] {
				f = append(f, ru)
			}
		}
		rules = f
	}
	r.phase(fmt.Sprintf("security.txt fetches (%d required private rules)", len(rules)))
	r.beginPhase(len(rules), sub)
	timeout := cfg.SecTxtTimeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	hc := SecTxtClient(timeout)
	w := newWriter(r.c.Store, r.logf)
	dnscheck.Runner(ctx, max(cfg.SecTxtWorkers, 1), rules, func(ctx context.Context, ru store.Rule) {
		defer r.rs.done.Add(1)
		res := sectxt.Check(ctx, hc, sectxt.URL(ru.Name), time.Now())
		if ctx.Err() != nil {
			return
		}
		if res.Status == sectxt.StatusUnknown {
			r.rs.errs.Add(1)
		}
		r.stat("sec_"+res.Status, 1)
		contacts := strings.Join(res.Contacts, " | ")
		if len(contacts) > 500 {
			contacts = contacts[:500]
		}
		prev, id, tid := ru.SecStatus, ru.ID, ru.TargetID
		w.put(func(tx *sql.Tx) error {
			if res.Status == sectxt.StatusUnknown && prev != "" && prev != sectxt.StatusUnknown {
				// transient failure: keep the last conclusive result
				return nil
			}
			if prev != "" && prev != res.Status && res.Status != sectxt.StatusUnknown {
				r.c.Store.AddEventTx(tx, r.id, tid, "security_txt", prev, res.Status, ru.Raw+": "+res.Detail)
			}
			return store.SaveSecTxtTx(tx, id, res.Status, res.Detail, res.URL, contacts, res.Expires, time.Now())
		})
	})
	if err := w.close(); err != nil {
		return err
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if only != nil {
		return r.reevaluateTargets(only)
	}
	return r.reevaluate(ctx, psl.SectionPrivate)
}
