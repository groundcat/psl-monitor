package analyze

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// Severity levels (higher = worse).
const (
	SevNone     = 0
	SevInfo     = 1
	SevLow      = 2
	SevMedium   = 3
	SevHigh     = 4
	SevCritical = 5
)

var SevNames = map[int]string{SevNone: "ok", SevInfo: "info", SevLow: "low", SevMedium: "medium", SevHigh: "high", SevCritical: "critical"}

// Confidence levels.
const (
	ConfConfirmed = "confirmed"
	ConfHigh      = "high"
	ConfMedium    = "medium"
	ConfLow       = "low"
)

// Flag types.
const (
	FlagExpired         = "expired"          // RDAP expiry date in the past
	FlagDropped         = "dropped"          // RDAP: domain not found (deleted / available)
	FlagRDAPVanished    = "rdap_vanished"    // RDAP record existed before, now 404
	FlagReRegistered    = "re_registered"    // RDAP creation date changed (new registration)
	FlagPendingDelete   = "pending_delete"   // RDAP status: pending delete / redemption
	FlagHold            = "hold"             // RDAP status: client/server hold
	FlagDefunct         = "defunct"          // NS missing >= grace days after having NS
	FlagNSMissing       = "ns_missing"       // NS missing, within grace period
	FlagChanged         = "ns_changed"       // NS fully replaced for >= grace days (changed hands?)
	FlagChanging        = "ns_changing"      // NS fully replaced, within grace period
	FlagParked          = "parked"           // current NS looks like a parking/expiry service
	FlagAppeared        = "ns_appeared"      // previously undelegated name now delegated
	FlagNeverResolved   = "never_resolved"   // private: no NS since monitoring began
	FlagExpiringSoon    = "expiring_soon"    // RDAP expiry within 30 days
	FlagExpiring90      = "expiring_90d"     // RDAP expiry within 90 days
	FlagShortTerm       = "short_term"       // private: expiry < 1 year away (PSL requires >1y)
	FlagNewlyRegistered = "newly_registered" // RDAP creation within the last year
	FlagTXTMissing      = "psl_txt_missing"  // private rule(s) lacking _psl TXT and not exempt
	FlagInconsistent    = "inconsistent"     // resolvers disagree
	FlagSecTxtMissing   = "security_txt"     // private rule(s) added on/after 2026-12-06 without a valid security.txt
)

// DefaultStaleICANNDays is the default for Input.StaleICANNDays.
const DefaultStaleICANNDays = 365

// FlagTypes is the ordered list for UI filters.
var FlagTypes = []string{FlagExpired, FlagDropped, FlagRDAPVanished, FlagReRegistered, FlagPendingDelete, FlagHold,
	FlagDefunct, FlagNSMissing, FlagNeverResolved, FlagChanged, FlagChanging, FlagParked, FlagAppeared,
	FlagExpiringSoon, FlagExpiring90, FlagShortTerm, FlagNewlyRegistered, FlagTXTMissing, FlagSecTxtMissing, FlagInconsistent}

// FlagHelp describes each flag for the UI.
var FlagHelp = map[string]string{
	FlagExpired:         "RDAP expiration date is in the past (ICANN suffixes expired longer ago than the configured cutoff, 1 year by default, are treated as registry-reserved and not flagged)",
	FlagDropped:         "RDAP says the domain does not exist (deleted / available for registration)",
	FlagRDAPVanished:    "RDAP previously returned a record, now returns 404",
	FlagReRegistered:    "RDAP creation date differs from the cached one: domain was re-registered",
	FlagPendingDelete:   "RDAP status indicates redemption / pending delete",
	FlagHold:            "RDAP status indicates client/server hold (not in zone)",
	FlagDefunct:         "Had NS records, now missing (NXDOMAIN/SERVFAIL/NODATA/timeout) for the full grace period",
	FlagNSMissing:       "Had NS records, currently missing; inside grace period",
	FlagChanged:         "NS set is completely disjoint from baseline for the full grace period (possible change of hands)",
	FlagChanging:        "NS set is disjoint from baseline; inside grace period",
	FlagParked:          "NS hostnames match known parking / expiry nameservers or keywords",
	FlagAppeared:        "Name was observed undelegated on several days and is now delegated",
	FlagNeverResolved:   "Private registrable domain has had no NS records since monitoring began (broken before tracking started)",
	FlagExpiringSoon:    "RDAP expiration within 30 days",
	FlagExpiring90:      "RDAP expiration within 90 days",
	FlagShortTerm:       "Private entry with less than 1 year of registration left (PSL expects >1 year)",
	FlagNewlyRegistered: "RDAP creation date within the last 365 days",
	FlagTXTMissing:      "Private rule lacks a _psl TXT record and is not in the exemption list",
	FlagInconsistent:    "Resolvers returned differing answers on the last check",
	FlagSecTxtMissing:   "Private rule added on/after 2026-12-06 has no valid security.txt (RFC 9116: HTTPS, text/plain, Contact, unexpired Expires) at https://<suffix>/.well-known/security.txt",
}

// Flag is one finding.
type Flag struct {
	Type       string `json:"type"`
	Severity   int    `json:"sev"`
	Confidence string `json:"conf"`
	Msg        string `json:"msg"`
}

// RDAPInfo is the cached RDAP view of a target.
type RDAPInfo struct {
	Result      string // found, not_found, unsupported, error, "" (never checked)
	Created     time.Time
	Expires     time.Time
	PrevCreated time.Time // creation date seen before the latest one (if different)
	Statuses    []string
	EverFound   bool
	CheckedAt   time.Time
}

// TXTInfo summarises _psl compliance across a target's private rules.
type TXTInfo struct {
	Checked int
	Missing []string // non-exempt rule names lacking _psl
}

// Input is everything evaluation needs.
type Input struct {
	Section string // icann / private
	DNS     NSState
	RDAP    RDAPInfo
	TXT     TXTInfo
	// SecTxtFailing lists required private rules whose security.txt check failed.
	SecTxtFailing []string
	ParkedNS      []string // NS hosts matching parking patterns
	Grace         int
	// StaleICANNDays is how many days past its expiry date an ICANN suffix's
	// registry record may linger before the date is treated as meaningless
	// (registry-reserved object) and no longer flagged as expired.
	// 0 means DefaultStaleICANNDays.
	StaleICANNDays int
	Now            time.Time
}

// Evaluate produces flags, sorted by severity descending.
func Evaluate(in Input) []Flag {
	var f []Flag
	add := func(t string, sev int, conf, msg string, a ...any) {
		f = append(f, Flag{Type: t, Severity: sev, Confidence: conf, Msg: fmt.Sprintf(msg, a...)})
	}
	priv := in.Section == "private"
	d := in.DNS
	r := in.RDAP
	now := in.Now
	dnsBad := d.State == DNSDefunct || d.State == DNSMissing
	dnsChanged := d.State == DNSChanged || d.State == DNSChanging

	// --- RDAP-based findings
	expired := r.Result == "found" && !r.Expires.IsZero() && r.Expires.Before(now)
	// An ICANN suffix whose registry record still exists long after its expiry
	// date is almost always a registry-reserved object: the date is stale
	// bookkeeping, not a lapse anyone can exploit.
	staleDays := in.StaleICANNDays
	if staleDays <= 0 {
		staleDays = DefaultStaleICANNDays
	}
	staleExpiry := expired && !priv && now.Sub(r.Expires) > time.Duration(staleDays)*24*time.Hour
	rdapExpired := expired && !staleExpiry
	if rdapExpired {
		days := int(now.Sub(r.Expires).Hours() / 24)
		sev := SevHigh
		switch {
		case dnsBad || dnsChanged || len(in.ParkedNS) > 0:
			sev = SevCritical
		case !priv && d.State == DNSNoNS:
			// registry placeholder object for a label that isn't delegated: stale
			// registry data, worth a look but not alarming
			sev = SevMedium
		}
		add(FlagExpired, sev, ConfConfirmed, "RDAP expiry %s (%d days ago)", r.Expires.Format("2006-01-02"), days)
	}
	if r.Result == "not_found" {
		switch {
		case priv:
			add(FlagDropped, SevCritical, ConfConfirmed, "registry RDAP returns 404: domain not registered")
		case r.EverFound:
			add(FlagDropped, SevCritical, ConfHigh, "registry RDAP returns 404 for a suffix it previously knew")
		}
		if r.EverFound && priv {
			add(FlagRDAPVanished, SevCritical, ConfConfirmed, "RDAP record existed previously and is now gone")
		}
	}
	if r.Result == "found" && !r.PrevCreated.IsZero() && !r.Created.IsZero() &&
		r.PrevCreated.UTC().Format("2006-01-02") != r.Created.UTC().Format("2006-01-02") {
		add(FlagReRegistered, SevCritical, ConfHigh, "creation date changed %s -> %s", r.PrevCreated.Format("2006-01-02"), r.Created.Format("2006-01-02"))
	}
	for _, st := range r.Statuses {
		s := strings.ToLower(strings.ReplaceAll(st, " ", ""))
		switch {
		case strings.Contains(s, "pendingdelete") || strings.Contains(s, "redemptionperiod") || strings.Contains(s, "pendingrestore"):
			add(FlagPendingDelete, SevCritical, ConfConfirmed, "RDAP status %q", st)
		case strings.HasSuffix(s, "hold") && (strings.HasPrefix(s, "client") || strings.HasPrefix(s, "server")):
			// For ICANN suffixes a registry-reserved, undelegated label on hold is
			// a common, intentional setup; it only matters if it was delegated before.
			if priv || d.State == DNSDefunct || d.State == DNSMissing {
				add(FlagHold, SevHigh, ConfConfirmed, "RDAP status %q", st)
			} else {
				add(FlagHold, SevLow, ConfConfirmed, "RDAP status %q (suffix not delegated)", st)
			}
		}
	}
	if r.Result == "found" && !expired && !r.Expires.IsZero() {
		left := r.Expires.Sub(now)
		days := int(left.Hours() / 24)
		switch {
		case left < 30*24*time.Hour:
			add(FlagExpiringSoon, SevHigh, ConfConfirmed, "expires %s (in %d days)", r.Expires.Format("2006-01-02"), days)
		case left < 90*24*time.Hour:
			add(FlagExpiring90, SevMedium, ConfConfirmed, "expires %s (in %d days)", r.Expires.Format("2006-01-02"), days)
		case priv && left < 365*24*time.Hour:
			add(FlagShortTerm, SevLow, ConfConfirmed, "expires %s (in %d days); PSL expects >1y", r.Expires.Format("2006-01-02"), days)
		}
	}
	if r.Result == "found" && !r.Created.IsZero() && now.Sub(r.Created) < 365*24*time.Hour {
		sev := SevMedium
		if !priv {
			sev = SevHigh // a suffix registered recently is unusual
		}
		add(FlagNewlyRegistered, sev, ConfConfirmed, "registered %s", r.Created.Format("2006-01-02"))
	}

	// --- DNS-based findings, confidence raised/lowered by RDAP
	rdapHealthy := r.Result == "found" && !expired
	rdapGone := r.Result == "not_found" || rdapExpired
	switch d.State {
	case DNSDefunct:
		switch {
		case rdapGone:
			add(FlagDefunct, SevCritical, ConfConfirmed, "no NS for %d days (%s), RDAP confirms not registered/expired", d.MissingDays, d.LastStatus)
		case rdapHealthy:
			add(FlagDefunct, SevMedium, ConfHigh, "no NS for %d days (%s) but registration is active: broken/lame delegation", d.MissingDays, d.LastStatus)
		case staleExpiry:
			add(FlagDefunct, SevHigh, ConfMedium, "no NS for %d days (%s); registry record has a stale expiry date (%s)", d.MissingDays, d.LastStatus, r.Expires.Format("2006-01-02"))
		default:
			add(FlagDefunct, SevHigh, ConfMedium, "no NS for %d days (%s); RDAP unavailable, possibly expired", d.MissingDays, d.LastStatus)
		}
	case DNSMissing:
		add(FlagNSMissing, SevLow, ConfLow, "NS missing for %d/%d days (%s)", d.MissingDays, in.Grace, d.LastStatus)
	case DNSChanged:
		sev, conf := SevHigh, ConfMedium
		if len(in.ParkedNS) > 0 || rdapGone {
			sev, conf = SevCritical, ConfHigh
		}
		add(FlagChanged, sev, conf, "NS replaced for %d days: %s -> %s", d.ChangedDays, strings.Join(d.Baseline, ","), strings.Join(d.Current, ","))
	case DNSChanging:
		add(FlagChanging, SevLow, ConfLow, "NS disjoint from baseline for %d/%d days: now %s", d.ChangedDays, in.Grace, strings.Join(d.Current, ","))
	case DNSNoNS:
		if priv && d.NegDays > 0 {
			switch {
			case rdapGone:
				// expired / dropped flags already carry the severity
			case d.NegDays >= in.Grace && rdapHealthy:
				add(FlagNeverResolved, SevMedium, ConfHigh, "no NS on %d check days (%s) but registration is active: broken delegation", d.NegDays, d.LastStatus)
			case d.NegDays >= in.Grace:
				add(FlagNeverResolved, SevHigh, ConfMedium, "no NS on %d check days (%s); RDAP unavailable, possibly expired", d.NegDays, d.LastStatus)
			default:
				add(FlagNeverResolved, SevLow, ConfLow, "no NS on %d/%d check days (%s)", d.NegDays, in.Grace, d.LastStatus)
			}
		}
	case DNSAppeared:
		sev := SevMedium
		if !priv {
			sev = SevHigh
		}
		add(FlagAppeared, sev, ConfMedium, "delegation appeared: %s", strings.Join(d.Current, ","))
	}
	if len(in.ParkedNS) > 0 {
		add(FlagParked, SevHigh, ConfMedium, "parking-like NS: %s", strings.Join(in.ParkedNS, ","))
	}
	if priv && len(in.TXT.Missing) > 0 {
		add(FlagTXTMissing, SevMedium, ConfConfirmed, "%d/%d rule(s) without _psl TXT: %s", len(in.TXT.Missing), in.TXT.Checked, truncList(in.TXT.Missing, 5))
	}
	if priv && len(in.SecTxtFailing) > 0 {
		add(FlagSecTxtMissing, SevMedium, ConfConfirmed, "%d rule(s) without a valid security.txt: %s", len(in.SecTxtFailing), truncList(in.SecTxtFailing, 5))
	}
	if d.Inconsistent && d.State == DNSOK {
		add(FlagInconsistent, SevInfo, ConfLow, "resolvers disagreed on last check")
	}
	f = mergeFlags(f)
	sort.SliceStable(f, func(i, j int) bool { return f[i].Severity > f[j].Severity })
	return f
}

// mergeFlags collapses flags of the same type (e.g. two matching RDAP
// statuses), keeping the highest severity and joining messages.
func mergeFlags(f []Flag) []Flag {
	idx := map[string]int{}
	var out []Flag
	for _, x := range f {
		if i, ok := idx[x.Type]; ok {
			if x.Severity > out[i].Severity {
				out[i].Severity, out[i].Confidence = x.Severity, x.Confidence
			}
			out[i].Msg += "; " + x.Msg
			continue
		}
		idx[x.Type] = len(out)
		out = append(out, x)
	}
	return out
}

// MaxSeverity of a flag set.
func MaxSeverity(f []Flag) int {
	m := SevNone
	for _, x := range f {
		if x.Severity > m {
			m = x.Severity
		}
	}
	return m
}

func truncList(s []string, n int) string {
	if len(s) <= n {
		return strings.Join(s, ",")
	}
	return strings.Join(s[:n], ",") + fmt.Sprintf(",... (+%d)", len(s)-n)
}
