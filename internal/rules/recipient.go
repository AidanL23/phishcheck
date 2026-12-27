package rules

import (
	"context"
	"slices"
	"strings"

	pb "github.com/AidanL23/phishcheck/gen/go/phishcheck/v1"
	"github.com/AidanL23/phishcheck/internal/email"
)

// noRecipient fires when neither To nor Cc shows an address, as in
// "undisclosed-recipients:;": the mail went to a hidden list (#71). MEDIUM, as
// clubs and schools write to their members in Bcc.
type noRecipient struct{}

func (noRecipient) ID() string { return "RECIPIENT_NOT_SHOWN" }

func (r noRecipient) Check(_ context.Context, m *email.Message) []Finding {
	if len(m.Recipients) > 0 {
		return nil
	}
	return []Finding{{
		RuleID:      r.ID(),
		Severity:    pb.Severity_SEVERITY_MEDIUM,
		Description: "The mail shows no recipient: it was sent to a hidden list of people",
		Evidence:    "no address in To or Cc", // fixed text so the report line isn't blank
	}}
}

// internalMail reports whether the mail is from one address of a company to
// another, with the sender proven by DMARC. Mail to the sender's own address
// doesn't count: phishing sent in Bcc is often addressed that way.
func internalMail(m *email.Message) bool {
	return trustedDMARCPass(m) && slices.ContainsFunc(m.Recipients, func(to string) bool {
		return onDomain(to, m.From.RegisteredDomain) && !strings.EqualFold(to, m.From.Address)
	})
}
