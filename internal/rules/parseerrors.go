package rules

import (
	"context"
	"fmt"
	"strings"

	pb "github.com/AidanL23/phishcheck/gen/go/phishcheck/v1"
	"github.com/AidanL23/phishcheck/internal/email"
)

// maxParseErrorFindings caps the findings one email can produce here. A badly
// broken message can yield hundreds of parser warnings, and a report buried
// in them hides the findings that matter.
const maxParseErrorFindings = 20

// parseError surfaces each non-fatal parser problem (a From header that
// wouldn't parse, an A-R header with no authserv-id) as an INFO finding, so
// the analyst knows which parts of the email the other rules couldn't check.
// INFO: broken headers are common in legitimate bulk mail too, so never scored.
type parseError struct{}

func (parseError) ID() string { return "PARSE_ERROR" }

func (r parseError) Check(_ context.Context, m *email.Message) []Finding {
	var out []Finding
	for i, pe := range m.ParseErrors {
		if i == maxParseErrorFindings {
			// One summary line instead of silently dropping the rest.
			out = append(out, r.finding(fmt.Sprintf("parse errors not shown: %d more", len(m.ParseErrors)-i)))
			break
		}
		// Parse already makes ParseErrors valid UTF-8; this repeats it so the
		// rule is safe on a hand-built Message too (rule tests build them directly).
		// Invalid UTF-8 in a proto string fails proto.Marshal on Day 5.
		out = append(out, r.finding(strings.ToValidUTF8(pe, "\uFFFD")))
	}
	return out
}

// finding builds one PARSE_ERROR finding; only the evidence differs.
func (r parseError) finding(evidence string) Finding {
	return Finding{
		RuleID:      r.ID(),
		Severity:    pb.Severity_SEVERITY_INFO,
		Description: "Part of the email could not be parsed cleanly; rules that depend on it may have missed something",
		Evidence:    evidence,
	}
}
