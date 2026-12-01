// Package analyze runs the rules over a parsed Message.
package analyze

import (
	"context"
	"fmt"

	"github.com/AidanL23/phishcheck/internal/email"
	"github.com/AidanL23/phishcheck/internal/rules"
)

// Run calls each rule in order and returns the deduped findings.
// It returns an error, not a partial list, if ctx ends between rules: a
// timed-out analysis must never look like a clean one.
func Run(ctx context.Context, m *email.Message, rs []rules.Rule) ([]rules.Finding, error) {
	var all []rules.Finding
	for _, r := range rs {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("analyze: before rule %s: %w", r.ID(), err)
		}
		all = append(all, r.Check(ctx, m)...)
	}
	return dedupe(all), nil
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
