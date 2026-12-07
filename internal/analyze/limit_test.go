package analyze_test

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	pb "github.com/AidanL23/phishcheck/gen/go/phishcheck/v1"
	"github.com/AidanL23/phishcheck/internal/analyze"
	"github.com/AidanL23/phishcheck/internal/email"
	"github.com/AidanL23/phishcheck/internal/rules"
)

// fakeRule returns fixed findings, so the cap can be tested without building
// an email that makes a real rule fire 26 times.
type fakeRule struct{ fs []rules.Finding }

func (fakeRule) ID() string                                              { return "FAKE" }
func (r fakeRule) Check(context.Context, *email.Message) []rules.Finding { return r.fs }

func runFake(t *testing.T, fs ...rules.Finding) []rules.Finding {
	t.Helper()
	got, err := analyze.Findings(context.Background(), &email.Message{}, []rules.Rule{fakeRule{fs}})
	if err != nil {
		t.Fatalf("Findings: %v", err)
	}
	return got
}

func TestFindingsCappedPerRule(t *testing.T) {
	var fs []rules.Finding
	for i := range analyze.MaxFindingsPerRule + 5 {
		fs = append(fs, rules.Finding{RuleID: "FAKE", Severity: pb.Severity_SEVERITY_LOW, Evidence: fmt.Sprintf("low %d", i)})
	}
	// The HIGH comes last, where "keep the first 20" would drop it.
	fs = append(fs, rules.Finding{RuleID: "FAKE", Severity: pb.Severity_SEVERITY_HIGH, Evidence: "high"})

	got := runFake(t, fs...)

	if len(got) != analyze.MaxFindingsPerRule+1 {
		t.Fatalf("got %d findings, want %d kept plus 1 note:\n%s", len(got), analyze.MaxFindingsPerRule, dump(got))
	}
	if !slices.ContainsFunc(got, func(f rules.Finding) bool { return f.Evidence == "high" }) {
		t.Errorf("the HIGH finding was dropped:\n%s", dump(got))
	}
	note := got[len(got)-1]
	if note.RuleID != analyze.TruncatedRuleID || note.Severity != pb.Severity_SEVERITY_INFO ||
		note.Evidence != "FAKE: 6 more not shown" {
		t.Errorf("note = %s %s %q", note.RuleID, note.Severity, note.Evidence)
	}
}

func TestEvidenceClipped(t *testing.T) {
	// The prefix is 25 bytes, an odd number, and é is 2 bytes, so byte 2048
	// falls inside an é. A cut that ignored runes would leave invalid UTF-8.
	const prefix = "http://evil.example.net/x"
	long := prefix + strings.Repeat("é", 5000)

	ev := runFake(t, rules.Finding{RuleID: "FAKE", Severity: pb.Severity_SEVERITY_LOW, Evidence: long})[0].Evidence

	if len(ev) > analyze.MaxEvidenceBytes+30 { // 30 bytes for the "...[N more bytes]" marker
		t.Errorf("evidence is %d bytes", len(ev))
	}
	if !utf8.ValidString(ev) {
		t.Errorf("clip split a rune: %q", ev[len(ev)-30:])
	}
	if !strings.HasPrefix(ev, prefix) || !strings.HasSuffix(ev, " more bytes]") {
		t.Errorf("evidence = %q...%q", ev[:30], ev[len(ev)-30:])
	}
}
