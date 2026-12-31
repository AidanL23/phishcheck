package rules

import (
	"context"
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
// others there only, with the sender proven by DMARC. Every recipient, as the
// sender could add a made-up colleague to any mail. Mail to the sender's own
// address doesn't count: phishing sent in Bcc is often addressed that way.
func internalMail(m *email.Message) bool {
	if !TrustedDMARCPass(m) {
		return false
	}
	colleague := false
	for _, to := range m.Recipients {
		if !atCompany(to, m.From.RegisteredDomain) {
			return false
		}
		colleague = colleague || !strings.EqualFold(to, m.From.Address)
	}
	return colleague
}
