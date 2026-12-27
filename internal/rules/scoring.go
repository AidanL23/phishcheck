package rules

import (
	"cmp"
	"slices"

	pb "github.com/AidanL23/phishcheck/gen/go/phishcheck/v1"
)

// Scoring lives here and nowhere else: rules report what they saw, these
// tables decide what it is worth. Tuning is a table edit.

// severityWeights is a finding's default weight. INFO is absent, so it is 0.
var severityWeights = map[pb.Severity]int32{
	pb.Severity_SEVERITY_HIGH:   20,
	pb.Severity_SEVERITY_MEDIUM: 10,
	pb.Severity_SEVERITY_LOW:    5,
}

// ruleWeights overrides the default where severity undersells the signal.
// Only for a rule's HIGH findings: LINK_TEXT_MISMATCH is LOW when the link
// goes to the sender's own DMARC-verified domain (#52), and worth 5 then.
var ruleWeights = map[string]int32{
	"ATTACHMENT_DOUBLE_EXTENSION":   30,
	"SENDER_DOMAIN_NXDOMAIN":        30,
	"AUTH_DMARC_FAIL":               25,
	"DISPLAY_NAME_EMBEDDED_ADDRESS": 25,
	"LINK_TEXT_MISMATCH":            25,
	"URL_LOOKALIKE_DOMAIN":          25,
}

// mediumWeights is the same for a rule's MEDIUM findings.
var mediumWeights = map[string]int32{
	"AUTH_SENDER_UNVERIFIED": 15,
}

// sameProblem lists, for a rule, the rules that report the same problem from
// another side. Their points count toward its weight, so one badly set up
// domain isn't scored twice: many small honest senders have one (#69). In
// order, as a rule here can be in a later one's list, which then counts only
// what that rule has left. Counting more would let one more bad finding lower
// the score.
var sameProblem = []struct {
	rule   string
	others []string
}{
	{"AUTH_SENDER_UNVERIFIED", []string{"AUTH_SPF_FAIL", "AUTH_DKIM_FAIL", "SENDER_DOMAIN_NO_SPF"}},
	// These already say that the name, or any mail, doesn't belong there (#70).
	{"SENDER_DOMAIN_UNRELATED", []string{"DISPLAY_NAME_BRAND_MISMATCH", "SENDER_DEFAULT_TENANT_DOMAIN"}},
	// These are other ways to say that the name doesn't fit the address (#87).
	{"CRYPTO_LURE", []string{"SENDER_DOMAIN_UNRELATED", "DISPLAY_NAME_BRAND_MISMATCH", "FREE_MAILBOX_ORGANIZATION"}},
	// A weak setup is as common in a small club or shop that writes to its members (#71).
	{"RECIPIENT_NOT_SHOWN", []string{"AUTH_SENDER_UNVERIFIED", "AUTH_SPF_FAIL", "AUTH_DKIM_FAIL", "SENDER_DOMAIN_NO_SPF"}},
}

// Score thresholds: below suspiciousAt is clean.
const (
	suspiciousAt     = 20
	likelyPhishingAt = 50
)

// ruleCapFactor limits one rule to this many times its weight, so 40
// shortened links can't add up to a phishing verdict on their own.
const ruleCapFactor = 2

// Result is the score of one email's findings.
type Result struct {
	Points  []int32 // Points[i] is what findings[i] added, after the cap and sameProblem
	Total   int32   // the sum of Points
	Verdict pb.Verdict
}

// weight is what a finding is worth before the cap. INFO is always 0, even for
// a rule with an override: INFO means "worth knowing", never evidence.
func weight(f Finding) int32 {
	if f.Severity == pb.Severity_SEVERITY_INFO {
		return 0
	}
	if w, ok := ruleWeights[f.RuleID]; ok && f.Severity == pb.Severity_SEVERITY_HIGH {
		return w
	}
	if w, ok := mediumWeights[f.RuleID]; ok && f.Severity == pb.Severity_SEVERITY_MEDIUM {
		return w
	}
	return severityWeights[f.Severity]
}

// Score applies the weights, the per-rule cap and sameProblem. It does not reorder or
// modify findings.
func Score(findings []Finding) Result {
	res := Result{Points: make([]int32, len(findings))}

	// Heaviest first. Some rules mix severities (risky attachment types), and
	// the result must not depend on which one happened to be found first.
	order := make([]int, len(findings))
	for i := range order {
		order[i] = i
	}
	slices.SortStableFunc(order, func(a, b int) int {
		return cmp.Compare(weight(findings[b]), weight(findings[a]))
	})

	limit := make(map[string]int32) // rule ID -> its cap
	used := make(map[string]int32)  // rule ID -> points given so far
	for _, i := range order {
		f := findings[i]
		w := weight(f)
		// The first one seen is the heaviest, so it sets the rule's cap.
		if _, ok := limit[f.RuleID]; !ok {
			limit[f.RuleID] = ruleCapFactor * w
		}
		p := min(w, limit[f.RuleID]-used[f.RuleID])
		used[f.RuleID] += p
		res.Points[i] = p
		res.Total += p
	}
	for _, same := range sameProblem {
		var counted int32
		for i, f := range findings {
			if !f.ReplyTo && slices.Contains(same.others, f.RuleID) {
				counted += res.Points[i]
			}
		}
		for i, f := range findings {
			if f.RuleID == same.rule {
				cut := min(counted, res.Points[i])
				res.Points[i] -= cut
				res.Total -= cut
			}
		}
	}
	res.Verdict = verdictFor(res.Total)
	return res
}

// verdictFor turns a total score into the report's verdict.
func verdictFor(total int32) pb.Verdict {
	switch {
	case total >= likelyPhishingAt:
		return pb.Verdict_VERDICT_LIKELY_PHISHING
	case total >= suspiciousAt:
		return pb.Verdict_VERDICT_SUSPICIOUS
	default:
		return pb.Verdict_VERDICT_CLEAN
	}
}
