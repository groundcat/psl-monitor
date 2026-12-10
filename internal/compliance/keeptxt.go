package compliance

import (
	_ "embed"
	"strings"
	"sync"
)

// The PSL guidelines were amended on 2022-02-02 (commit 808fa54 of the
// former publicsuffix/list wiki, Jothan Frakes; the guidelines moved to
// docs/guidelines.md in the main repository in November 2026) to require
// that _psl TXT records stay in place after validation, to announce that
// continued inclusion is desired; missing records are to be used when
// removing stale entries. Rules already on the list before that change were
// never told to keep their record.
const (
	KeepTXTGuidelineCommit = "808fa54"
	KeepTXTGuidelineDate   = "2022-02-02"
	KeepTXTGuidelineURL    = "https://github.com/publicsuffix/list/blob/main/docs/guidelines.md#rfc8553-dns-authentication"
	// Pre808fa54ListCommit is the last public_suffix_list.dat commit before
	// the guideline change (2022-02-01); its private rules form the exempt set.
	Pre808fa54ListCommit = "b014d57fdbf4c58b8748dca493365a57270396cf"
)

// Every private suffix submitted from 2026-12-06 on must publish an RFC 9116
// security.txt at https://<suffix>/.well-known/security.txt (PR template
// "Abuse Contact" section, publicsuffix/list #3616; enforced by psltool's
// online validation). A rule counts as submitted on or after that date if it
// first appeared in the list then; everything already listed is exempt.
const (
	SecTxtEffectiveDate = "2026-12-06"
	SecTxtTemplateURL   = "https://github.com/publicsuffix/list/blob/main/.github/pull_request_template.md"
	// SecTxtBaselineListCommit is the last public_suffix_list.dat commit
	// before the effective date (2026-12-05); its private rules are exempt.
	SecTxtBaselineListCommit = "6337af6d6145cc2cc6fb0c4b85bd51c56ce552fd"
)

var (
	//go:embed pre808fa54.txt
	pre808fa54 string
	//go:embed pre20261206.txt
	pre20261206 string

	keepExempt   = ruleSet(&pre808fa54)
	secTxtExempt = ruleSet(&pre20261206)
)

// KeepTXTExempt reports whether a private rule (as written, lower-case) was
// already on the PSL before the keep-in-place requirement (808fa54), and is
// therefore not required to keep its _psl TXT record. All later private rules
// are required to keep it.
func KeepTXTExempt(raw string) bool { return keepExempt()[strings.ToLower(raw)] }

// SecTxtExempt reports whether a private rule was already on the PSL before
// the security.txt requirement took effect.
func SecTxtExempt(raw string) bool { return secTxtExempt()[strings.ToLower(raw)] }

// ruleSet lazily parses an embedded rule list (one rule per line, # comments).
func ruleSet(src *string) func() map[string]bool {
	return sync.OnceValue(func() map[string]bool {
		m := map[string]bool{}
		for _, l := range strings.Split(*src, "\n") {
			l = strings.TrimSpace(l)
			if l != "" && !strings.HasPrefix(l, "#") {
				m[l] = true
			}
		}
		return m
	})
}
