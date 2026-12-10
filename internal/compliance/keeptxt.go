package compliance

import (
	_ "embed"
	"strings"
	"sync"
)

// The PSL guidelines were amended on 2022-02-02 (commit 808fa54 of the
// former publicsuffix/list wiki, Jothan Frakes; the guidelines moved to
// docs/guidelines.md in the main repository in November 2026) to require that _psl TXT records stay in
// place after validation, to announce that continued inclusion is desired;
// missing records are to be used when removing stale entries. Rules already
// on the list before that change were never told to keep their record.
const (
	KeepTXTGuidelineCommit = "808fa54"
	KeepTXTGuidelineDate   = "2022-02-02"
	KeepTXTGuidelineURL    = "https://github.com/publicsuffix/list/blob/main/docs/guidelines.md#rfc8553-dns-authentication"
	// Pre808fa54ListCommit is the last public_suffix_list.dat commit before
	// the guideline change (2022-02-01); its private rules form the exempt set.
	Pre808fa54ListCommit = "b014d57fdbf4c58b8748dca493365a57270396cf"
)

//go:embed pre808fa54.txt
var pre808fa54 string

var (
	keepOnce   sync.Once
	keepExempt map[string]bool
)

// KeepTXTExempt reports whether a private rule (as written, lower-case) was
// already on the PSL before the keep-in-place requirement (808fa54), and is
// therefore not required to keep its _psl TXT record. All later private rules
// are required to keep it.
func KeepTXTExempt(raw string) bool {
	keepOnce.Do(func() {
		keepExempt = map[string]bool{}
		for _, l := range strings.Split(pre808fa54, "\n") {
			l = strings.TrimSpace(l)
			if l != "" && !strings.HasPrefix(l, "#") {
				keepExempt[l] = true
			}
		}
	})
	return keepExempt[strings.ToLower(raw)]
}
