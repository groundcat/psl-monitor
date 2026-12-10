package analyze

import (
	"testing"
	"time"

	"psl-monitor/internal/dnscheck"
)

var t0 = time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)

func day(n int) time.Time { return t0.Add(time.Duration(n) * 24 * time.Hour) }

func ok(n int, ns ...string) Observation {
	return Observation{Status: dnscheck.StatusOK, Records: ns, At: day(n)}
}
func neg(n int, st string) Observation { return Observation{Status: st, At: day(n)} }

func TestDefunctAfterGrace(t *testing.T) {
	s := &NSState{}
	Apply(s, ok(0, "a.ns", "b.ns"), 5)
	if s.State != DNSOK {
		t.Fatal(s.State)
	}
	for i := 1; i <= 4; i++ {
		Apply(s, neg(i, dnscheck.StatusServFail), 5)
		if s.State != DNSMissing {
			t.Fatalf("day %d: %s", i, s.State)
		}
	}
	// same-day re-run must not advance the counter
	Apply(s, Observation{Status: dnscheck.StatusNXDomain, At: day(4).Add(time.Hour)}, 5)
	if s.State != DNSMissing || s.MissingDays != 4 {
		t.Fatalf("same-day rerun advanced: %s %d", s.State, s.MissingDays)
	}
	ev := Apply(s, neg(5, dnscheck.StatusNXDomain), 5)
	if s.State != DNSDefunct || ev == nil {
		t.Fatalf("want defunct got %s", s.State)
	}
	// inconclusive error keeps state
	Apply(s, neg(6, dnscheck.StatusError), 5)
	if s.State != DNSDefunct {
		t.Fatal(s.State)
	}
	// recovery
	Apply(s, ok(7, "b.ns"), 5)
	if s.State != DNSOK || s.MissingDays != 0 {
		t.Fatal(s.State)
	}
}

func TestBlipDoesNotFlag(t *testing.T) {
	s := &NSState{}
	Apply(s, ok(0, "a.ns"), 5)
	Apply(s, neg(1, dnscheck.StatusTimeout), 5)
	Apply(s, ok(2, "a.ns"), 5)
	if s.State != DNSOK || s.MissingDays != 0 {
		t.Fatal(s.State)
	}
}

func TestPartialOverlapIsUnchanged(t *testing.T) {
	s := &NSState{}
	Apply(s, ok(0, "ns1.cctld.net", "ns2.cctld.net"), 5)
	Apply(s, ok(1, "ns1.cctld.net", "ns2.cctld.net", "ns3.cctld.net"), 5)
	Apply(s, ok(2, "ns3.cctld.net"), 5) // overlaps updated baseline
	if s.State != DNSOK {
		t.Fatal(s.State)
	}
}

func TestChangedHands(t *testing.T) {
	s := &NSState{}
	Apply(s, ok(0, "ns1.cctld.net", "ns2.cctld.net"), 5)
	for i := 1; i <= 4; i++ {
		Apply(s, ok(i, "ns1.sedoparking.com", "ns2.sedoparking.com"), 5)
		if s.State != DNSChanging {
			t.Fatalf("day %d %s", i, s.State)
		}
	}
	Apply(s, ok(5, "ns2.sedoparking.com", "ns1.sedoparking.com"), 5)
	if s.State != DNSChanged {
		t.Fatal(s.State)
	}
	// baseline is retained until acknowledged
	if s.Baseline[0] != "ns1.cctld.net" {
		t.Fatal(s.Baseline)
	}
	Acknowledge(s, day(6))
	if s.State != DNSOK || s.Baseline[0] != "ns1.sedoparking.com" || s.Previous[0] != "ns1.cctld.net" {
		t.Fatalf("%+v", s)
	}
}

func TestChangeRevertsWithinGrace(t *testing.T) {
	s := &NSState{}
	Apply(s, ok(0, "a"), 5)
	Apply(s, ok(1, "z"), 5)
	Apply(s, ok(2, "a"), 5)
	if s.State != DNSOK || s.ChangedDays != 0 {
		t.Fatal(s.State)
	}
}

func TestNeverDelegatedThenAppears(t *testing.T) {
	s := &NSState{}
	for i := 0; i < 5; i++ {
		Apply(s, neg(i, dnscheck.StatusNoData), 5)
	}
	if s.State != DNSNoNS {
		t.Fatal(s.State)
	}
	Apply(s, ok(5, "evil.ns"), 5)
	if s.State != DNSAppeared {
		t.Fatal(s.State)
	}
}

func TestFirstSeenNotAppeared(t *testing.T) {
	s := &NSState{}
	Apply(s, neg(0, dnscheck.StatusNoData), 5)
	Apply(s, ok(1, "a"), 5)
	if s.State != DNSOK {
		t.Fatal(s.State)
	}
}

func TestEvaluateConfidence(t *testing.T) {
	now := day(10)
	base := NSState{State: DNSDefunct, MissingDays: 5, LastStatus: "nxdomain", Baseline: []string{"a"}}
	f := Evaluate(Input{Section: "private", DNS: base, RDAP: RDAPInfo{Result: "found", Expires: day(5)}, Grace: 5, Now: now})
	if f[0].Severity != SevCritical || f[0].Type != FlagExpired {
		t.Fatalf("%+v", f)
	}
	var def Flag
	for _, x := range f {
		if x.Type == FlagDefunct {
			def = x
		}
	}
	if def.Confidence != ConfConfirmed {
		t.Fatalf("%+v", def)
	}
	f = Evaluate(Input{Section: "private", DNS: base, RDAP: RDAPInfo{Result: "unsupported"}, Grace: 5, Now: now})
	if len(f) != 1 || f[0].Confidence != ConfMedium || f[0].Severity != SevHigh {
		t.Fatalf("%+v", f)
	}
	f = Evaluate(Input{Section: "private", DNS: base, RDAP: RDAPInfo{Result: "found", Expires: day(1000)}, Grace: 5, Now: now})
	if len(f) != 1 || f[0].Severity != SevMedium {
		t.Fatalf("%+v", f)
	}
}

func TestEvaluateExpiryWindows(t *testing.T) {
	now := day(0)
	cases := map[time.Duration]string{
		10 * 24 * time.Hour:  FlagExpiringSoon,
		60 * 24 * time.Hour:  FlagExpiring90,
		200 * 24 * time.Hour: FlagShortTerm,
	}
	for d, want := range cases {
		f := Evaluate(Input{Section: "private", DNS: NSState{State: DNSOK}, RDAP: RDAPInfo{Result: "found", Expires: now.Add(d), Created: day(-4000)}, Now: now})
		if len(f) != 1 || f[0].Type != want {
			t.Errorf("%v: %+v", d, f)
		}
	}
	f := Evaluate(Input{Section: "icann", DNS: NSState{State: DNSOK}, RDAP: RDAPInfo{Result: "found", Expires: now.Add(200 * 24 * time.Hour)}, Now: now})
	if len(f) != 0 {
		t.Errorf("icann short term should not flag: %+v", f)
	}
}

func TestEvaluateICANNNotFound(t *testing.T) {
	// many ICANN labels are not registry objects; 404 without history is not a finding
	f := Evaluate(Input{Section: "icann", DNS: NSState{State: DNSNoNS}, RDAP: RDAPInfo{Result: "not_found"}, Now: day(0)})
	if len(f) != 0 {
		t.Fatalf("%+v", f)
	}
	f = Evaluate(Input{Section: "icann", DNS: NSState{State: DNSNoNS}, RDAP: RDAPInfo{Result: "not_found", EverFound: true}, Now: day(0)})
	if len(f) != 1 || f[0].Type != FlagDropped {
		t.Fatalf("%+v", f)
	}
}

func TestParking(t *testing.T) {
	p := NewParking(DefaultParkingNS, DefaultParkingKeywords)
	got := p.Match([]string{"ns1.sedoparking.com.", "ns3.sedoparking.com", "dns1.registrar-servers.com", "ns1.sparkasse.de", "expired-domain.domrobot.com", "ns1.domrobot.com", "ns1.jordan.com", "ns.parked-domain.example"})
	want := []string{"ns1.sedoparking.com", "ns3.sedoparking.com", "expired-domain.domrobot.com", "ns.parked-domain.example"}
	if len(got) != len(want) {
		t.Fatalf("%v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("%v", got)
		}
	}
}

func TestNeverResolvedPrivate(t *testing.T) {
	now := day(0)
	d := NSState{State: DNSNoNS, NegDays: 1, LastStatus: "nxdomain"}
	f := Evaluate(Input{Section: "private", DNS: d, Grace: 5, Now: now})
	if len(f) != 1 || f[0].Type != FlagNeverResolved || f[0].Severity != SevLow {
		t.Fatalf("%+v", f)
	}
	d.NegDays = 5
	f = Evaluate(Input{Section: "private", DNS: d, RDAP: RDAPInfo{Result: "found", Expires: day(7), Created: day(-4000)}, Grace: 5, Now: now})
	if f[0].Type != FlagExpiringSoon || f[1].Type != FlagNeverResolved || f[1].Severity != SevMedium {
		t.Fatalf("%+v", f)
	}
	// ICANN labels without delegation are normal
	if f := Evaluate(Input{Section: "icann", DNS: d, Grace: 5, Now: now}); len(f) != 0 {
		t.Fatalf("%+v", f)
	}
}

func TestAppearedRequiresConsistency(t *testing.T) {
	s := &NSState{}
	Apply(s, neg(0, dnscheck.StatusNXDomain), 5)
	Apply(s, neg(1, dnscheck.StatusNXDomain), 5)
	Apply(s, Observation{Status: dnscheck.StatusOK, Records: []string{"x"}, Inconsistent: true, At: day(2)}, 5)
	if s.State != DNSNoNS || len(s.Baseline) != 0 {
		t.Fatalf("inconsistent positive should not create appearance: %+v", s)
	}
	Apply(s, ok(3, "x"), 5)
	if s.State != DNSAppeared {
		t.Fatal(s.State)
	}
}

func TestParkingOwnName(t *testing.T) {
	p := NewParking(DefaultParkingNS, DefaultParkingKeywords)
	if got := p.MatchFor("forsale", []string{"v0n0.nic.forsale"}); len(got) != 0 {
		t.Fatal(got)
	}
	if got := p.MatchFor("parkit.example", []string{"ns1.parkit.example"}); len(got) != 0 {
		t.Fatal(got)
	}
	if got := p.MatchFor("foo.com", []string{"ns1.dns-parking.com"}); len(got) != 1 {
		t.Fatal(got)
	}
}

func TestReRegisteredIgnoresSubDay(t *testing.T) {
	c := time.Date(1996, 10, 11, 4, 0, 0, 166e6, time.UTC)
	f := Evaluate(Input{Section: "private", DNS: NSState{State: DNSOK}, RDAP: RDAPInfo{Result: "found", Created: c, PrevCreated: c.Truncate(time.Second), Expires: day(2000)}, Now: day(0)})
	if len(f) != 0 {
		t.Fatalf("%+v", f)
	}
	f = Evaluate(Input{Section: "private", DNS: NSState{State: DNSOK}, RDAP: RDAPInfo{Result: "found", Created: day(-30), PrevCreated: c, Expires: day(2000)}, Now: day(0)})
	if f[0].Type != FlagReRegistered {
		t.Fatalf("%+v", f)
	}
}

func TestICANNPlaceholders(t *testing.T) {
	now := day(0)
	d := NSState{State: DNSNoNS, NegDays: 3, LastStatus: "nxdomain"}
	f := Evaluate(Input{Section: "icann", DNS: d, RDAP: RDAPInfo{Result: "found", Expires: day(-200), Statuses: []string{"server hold"}}, Now: now})
	if MaxSeverity(f) != SevMedium || f[0].Type != FlagExpired {
		t.Fatalf("%+v", f)
	}
	// expired for more than a year: registry-reserved object, expiry not flagged
	f = Evaluate(Input{Section: "icann", DNS: d, RDAP: RDAPInfo{Result: "found", Expires: day(-900), Statuses: []string{"server hold"}}, Now: now})
	if MaxSeverity(f) != SevLow || hasType(f, FlagExpired) {
		t.Fatalf("%+v", f)
	}
	f = Evaluate(Input{Section: "icann", DNS: NSState{State: DNSOK, Current: []string{"a"}}, RDAP: RDAPInfo{Result: "found", Expires: day(-400)}, Now: now})
	if len(f) != 0 {
		t.Fatalf("%+v", f)
	}
	// the cutoff is configurable
	f = Evaluate(Input{Section: "icann", DNS: NSState{State: DNSOK, Current: []string{"a"}}, RDAP: RDAPInfo{Result: "found", Expires: day(-400)}, StaleICANNDays: 730, Now: now})
	if !hasType(f, FlagExpired) {
		t.Fatalf("%+v", f)
	}
	f = Evaluate(Input{Section: "icann", DNS: NSState{State: DNSOK, Current: []string{"a"}}, RDAP: RDAPInfo{Result: "found", Expires: day(-200)}, StaleICANNDays: 90, Now: now})
	if len(f) != 0 {
		t.Fatalf("%+v", f)
	}
	// the exemption is ICANN-only: private domains expired long ago stay critical
	f = Evaluate(Input{Section: "private", DNS: NSState{State: DNSOK, Current: []string{"a"}}, RDAP: RDAPInfo{Result: "found", Expires: day(-900)}, Now: now})
	if !hasType(f, FlagExpired) {
		t.Fatalf("%+v", f)
	}
	// a delegated suffix that went defunct with a stale expiry is still notable
	dd := NSState{State: DNSDefunct, MissingDays: 5, Baseline: []string{"a"}, LastStatus: "nxdomain"}
	f = Evaluate(Input{Section: "icann", DNS: dd, RDAP: RDAPInfo{Result: "found", Expires: day(-900)}, Grace: 5, Now: now})
	if MaxSeverity(f) != SevHigh || hasType(f, FlagExpired) {
		t.Fatalf("%+v", f)
	}
	// a delegated suffix that went defunct with an expired registration is critical
	d = NSState{State: DNSDefunct, MissingDays: 5, Baseline: []string{"a"}, LastStatus: "nxdomain"}
	f = Evaluate(Input{Section: "icann", DNS: d, RDAP: RDAPInfo{Result: "found", Expires: day(-3)}, Grace: 5, Now: now})
	if MaxSeverity(f) != SevCritical {
		t.Fatalf("%+v", f)
	}
}

func hasType(f []Flag, typ string) bool {
	for _, x := range f {
		if x.Type == typ {
			return true
		}
	}
	return false
}

func TestMergeDuplicateFlags(t *testing.T) {
	f := Evaluate(Input{Section: "private", DNS: NSState{State: DNSOK}, RDAP: RDAPInfo{Result: "found", Statuses: []string{"pending delete", "redemption period"}, Expires: day(2000)}, Now: day(0)})
	if len(f) != 1 || f[0].Type != FlagPendingDelete {
		t.Fatalf("%+v", f)
	}
}

func TestSecTxtFlag(t *testing.T) {
	f := Evaluate(Input{Section: "private", DNS: NSState{State: DNSOK}, SecTxtFailing: []string{"new.example"}, Now: day(0)})
	if len(f) != 1 || f[0].Type != FlagSecTxtMissing || f[0].Severity != SevMedium {
		t.Fatalf("%+v", f)
	}
	// ICANN section is never subject to the requirement
	if f := Evaluate(Input{Section: "icann", DNS: NSState{State: DNSOK}, SecTxtFailing: []string{"x"}, Now: day(0)}); len(f) != 0 {
		t.Fatalf("%+v", f)
	}
}
