// Package analyze turns a raw email into a report.
package analyze

import (
	"cmp"
	"context"
	"fmt"
	"slices"

	pb "github.com/AidanL23/phishcheck/gen/go/phishcheck/v1"
	"github.com/AidanL23/phishcheck/internal/email"
	"github.com/AidanL23/phishcheck/internal/rules"
)

// Report size limits. The report goes back over gRPC, whose default message
// limit is 4 MB, and a 25 MB email can hold enough links to go past it.
// Worst case: even 25 rules x 20 findings x ~2 KB evidence is about 1 MB,
// and Report.urls is at most 1000 links x ~2 KB (email.MaxURLBytes), about
// 2 MB, so a report stays under 3 MB without the parts in report.go, and under gRPC's
// 4 MB with them. If you change a number, redo this sum.
const (
	MaxFindingsPerRule = 20
	MaxEvidenceBytes   = 2048
)

// TruncatedRuleID marks a note saying a rule hit MaxFindingsPerRule. Findings
// makes it, not a rule, so it isn't in rules.All(). It's INFO, so it never
// scores; it only tells the analyst the list is incomplete.
const TruncatedRuleID = "FINDINGS_TRUNCATED"

// Findings calls each rule in order and returns the deduped, capped findings.
// It returns an error, not a partial list, if ctx ends during the rules: a
// timed-out analysis must never look like a clean one.
func Findings(ctx context.Context, m *email.Message, rs []rules.Rule) ([]rules.Finding, error) {
	var all []rules.Finding
	for _, r := range rs {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("analyze: before rule %s: %w", r.ID(), err)
		}
		all = append(all, r.Check(ctx, m)...)
	}
	// Checked again: if time ran out during the last rule (DNS), its lookups
	// failed and the list is incomplete.
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("analyze: after rules: %w", err)
	}
	// Dedupe first, so repeats of one finding don't use up the cap.
	return limit(dedupe(all)), nil
}

// findingKey is a struct, not RuleID+Evidence joined into one string: joined,
// ("A", "BC") and ("AB", "C") would be the same key and one finding would vanish.
type findingKey struct {
	ruleID, evidence string
}

// dedupe drops findings whose RuleID and Evidence both match an earlier one,
// keeping the first. Without it, a URL that appears in both the text and the
// HTML part would be scored twice for the same evidence.
func dedupe(fs []rules.Finding) []rules.Finding {
	seen := make(map[findingKey]bool, len(fs))
	out := make([]rules.Finding, 0, len(fs))
	for _, f := range fs {
		k := findingKey{f.RuleID, f.Evidence}
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, f)
	}
	return out
}

// limit keeps at most MaxFindingsPerRule findings per rule, clips every
// Evidence to MaxEvidenceBytes, and adds one FINDINGS_TRUNCATED note for each
// rule that went over the cap.
//
// Within a rule, the most severe findings are kept: with "keep the first 20",
// 20 .html attachments (MEDIUM) would push out the .exe (HIGH) after them.
// Kept findings stay in their original order; report assembly sorts them.
func limit(fs []rules.Finding) []rules.Finding {
	byRule := make(map[string][]int) // rule ID -> indexes into fs
	for i, f := range fs {
		byRule[f.RuleID] = append(byRule[f.RuleID], i)
	}

	keep := make([]bool, len(fs))
	dropped := make(map[string]int)
	for id, idx := range byRule {
		if len(idx) > MaxFindingsPerRule {
			// Stable, so findings of equal severity keep the rule's order.
			slices.SortStableFunc(idx, func(a, b int) int {
				return cmp.Compare(fs[b].Severity, fs[a].Severity) // HIGH (4) first
			})
			dropped[id] = len(idx) - MaxFindingsPerRule
			idx = idx[:MaxFindingsPerRule]
		}
		for _, i := range idx {
			keep[i] = true
		}
	}

	out := make([]rules.Finding, 0, len(fs))
	var noted []string // rules with drops, in first-seen order so notes are deterministic
	for i, f := range fs {
		if !keep[i] {
			if !slices.Contains(noted, f.RuleID) {
				noted = append(noted, f.RuleID)
			}
			continue
		}
		// Clipped here, not in each rule, so a rule added later can't forget.
		f.Evidence = email.Clip(f.Evidence, MaxEvidenceBytes)
		out = append(out, f)
	}
	for _, id := range noted {
		out = append(out, rules.Finding{
			RuleID:      TruncatedRuleID,
			Severity:    pb.Severity_SEVERITY_INFO,
			Description: "A rule fired more times than the report keeps; the least severe extra findings were dropped",
			Evidence:    fmt.Sprintf("%s: %d more not shown", id, dropped[id]),
		})
	}
	return out
}
