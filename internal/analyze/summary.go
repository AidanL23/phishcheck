package analyze

import (
	"slices"
	"strings"

	pb "github.com/AidanL23/phishcheck/gen/go/phishcheck/v1"
	"github.com/AidanL23/phishcheck/internal/email"
	"github.com/AidanL23/phishcheck/internal/rules"
)

// summarize gives the facts an analyst reads first, about the email the score
// is from.
func summarize(m *email.Message, attached bool, trustedServer string) *pb.EmailSummary {
	s := &pb.EmailSummary{
		Subject:  email.Clip(m.Subject, maxFieldBytes),
		Date:     email.Clip(m.Date, maxFieldBytes),
		Auth:     summarizeAuth(m),
		Attached: attached,
	}
	if s.Auth != nil {
		s.Auth.TrustedServer = email.Clip(trustedServer, maxFieldBytes)
	}
	if m.From != nil {
		s.FromName = email.Clip(m.From.Name, maxFieldBytes)
		s.FromAddress = email.Clip(m.From.Address, maxFieldBytes)
	}
	return s
}

// summarizeAuth shows the topmost trusted header, or with none the topmost
// one, or nil. As in the rules, a failure in a lower trusted header counts and
// a pass there doesn't, so the summary never contradicts an AUTH_*_FAIL.
func summarizeAuth(m *email.Message) *pb.AuthSummary {
	if len(m.AuthResults) == 0 {
		return nil
	}
	i := slices.IndexFunc(m.AuthResults, func(ar email.AuthResult) bool { return ar.Trusted })
	if i < 0 {
		ar := m.AuthResults[0]
		// Microsoft's older headers name no server and start with a result,
		// which is then read as the server's name.
		if strings.Contains(ar.AuthservID, "=") {
			ar = email.ParseAuthResults("; "+ar.Raw, "")
		}
		return authSummary(ar)
	}
	out := authSummary(m.AuthResults[i])
	out.Trusted = true
	out.DmarcProvesSender = rules.TrustedDMARCPass(m)
	for _, ar := range m.AuthResults[i+1:] {
		if !ar.Trusted {
			continue
		}
		low := authSummary(ar)
		if low.Spf == "fail" || low.Spf == "softfail" && out.Spf != "fail" {
			out.Spf = low.Spf
		}
		if low.Dkim == "fail" {
			out.Dkim = low.Dkim
		}
		if low.Dmarc == "fail" {
			out.Dmarc = low.Dmarc
		}
	}
	return out
}

func authSummary(ar email.AuthResult) *pb.AuthSummary {
	out := &pb.AuthSummary{
		Server: email.Clip(ar.AuthservID, maxFieldBytes),
		Spf:    email.Clip(ar.SPF, maxFieldBytes),
		Dkim:   email.Clip(ar.DKIM, maxFieldBytes),
		Dmarc:  email.Clip(ar.DMARC, maxFieldBytes),

		PassUnproven: ar.PassUnproven,
	}
	if ar.DMARCFailed { // beside a pass for another From
		out.Dmarc = "fail"
	}
	return out
}
