package compliance

import "testing"

func TestEmbedded(t *testing.T) {
	e := Embedded()
	if len(e.MissingTXT) < 600 {
		t.Fatalf("missingTXT=%d", len(e.MissingTXT))
	}
	if !e.MissingTXT["akamai.net"] || !e.MissingTXT["001www.com"] {
		t.Fatal("expected entries missing")
	}
	if e.AcceptPRs["js.org"] != 264 || e.ReplacePRs[596] != 652 {
		t.Fatalf("accept/replace parse: %v %v", e.AcceptPRs, e.ReplacePRs)
	}
}

func TestEvaluate(t *testing.T) {
	e := Embedded()
	if s, prs := e.Evaluate("x.example", true, true, []string{"https://github.com/publicsuffix/list/pull/1234"}); s != TXTValid || prs[0] != 1234 {
		t.Fatal(s)
	}
	if s, _ := e.Evaluate("x.example", true, true, []string{"hello"}); s != TXTPresent {
		t.Fatal(s)
	}
	if s, _ := e.Evaluate("akamai.net", false, true, nil); s != TXTExempt {
		t.Fatal(s)
	}
	if s, _ := e.Evaluate("x.example", false, true, nil); s != TXTMissing {
		t.Fatal(s)
	}
	if s, _ := e.Evaluate("x.example", false, false, nil); s != TXTUnknown {
		t.Fatal(s)
	}
}

func TestKeepTXTExempt(t *testing.T) {
	// on the list long before 2022-02-02
	for _, r := range []string{"github.io", "blogspot.com", "*.0emm.com", "GitHub.io"} {
		if !KeepTXTExempt(r) {
			t.Errorf("%s should be 808fa54-exempt", r)
		}
	}
	// never on the pre-808fa54 list
	for _, r := range []string{"myaddr-new.dev", "example.invalid", ""} {
		if KeepTXTExempt(r) {
			t.Errorf("%q should not be exempt", r)
		}
	}
}

func TestSecTxtExempt(t *testing.T) {
	// on the list on 2026-12-05 (last commit before the requirement)
	for _, r := range []string{"github.io", "cans.page", "*.0e.vc"} {
		if !SecTxtExempt(r) {
			t.Errorf("%s should be exempt", r)
		}
	}
	// merged on/after 2026-12-06
	for _, r := range []string{"l.cd", "bot.cd", "zz.ac", "apps.mistral.run", "example.invalid"} {
		if SecTxtExempt(r) {
			t.Errorf("%s should be required", r)
		}
	}
}
