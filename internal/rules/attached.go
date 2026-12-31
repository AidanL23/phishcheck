package rules

import (
	"context"

	pb "github.com/AidanL23/phishcheck/gen/go/phishcheck/v1"
	"github.com/AidanL23/phishcheck/internal/email"
)

// attachedEmailSkipped says that an email inside this one was not analyzed, so
// a report on the wrapper isn't taken for one on the sample (#75).
type attachedEmailSkipped struct{}

func (attachedEmailSkipped) ID() string { return "ATTACHED_EMAIL_SKIPPED" }

func (r attachedEmailSkipped) Check(_ context.Context, m *email.Message) []Finding {
	skipped := m.AttachedSkipped
	if skipped == "" && m.Attached != nil {
		// The report may be about the outer email, and must still say it.
		skipped = m.Attached.AttachedSkipped
	}
	if skipped == "" {
		return nil
	}
	return []Finding{{
		RuleID:      r.ID(),
		Severity:    pb.Severity_SEVERITY_INFO,
		Description: "An attached email was not analyzed: save it as its own .eml file and submit that",
		Evidence:    skipped,
	}}
}
