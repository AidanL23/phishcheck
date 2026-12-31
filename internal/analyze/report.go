package analyze

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/AidanL23/phishcheck/gen/go/phishcheck/v1"
	"github.com/AidanL23/phishcheck/internal/email"
	"github.com/AidanL23/phishcheck/internal/rules"
)

// Caps for strings taken from the email. Without them, a few huge Received
// headers or filenames push the report past gRPC's 4 MB limit.
// Worst case on top of findings and URLs: 100 hops x ~2 KB, plus 500
// attachments (the MIME part limit) x ~0.6 KB, about 0.6 MB.
const (
	maxHopRawBytes = 1024
	maxFieldBytes  = 255
	maxErrorBytes  = 500 // a parse error quotes the email, so it needs a cap too
)

// Deps is what Run needs from outside the email.
type Deps struct {
	TrustedAuthserv string         // "" trusts no Authentication-Results header
	Resolver        rules.Resolver // required; tests pass a fake
	DNSTimeout      time.Duration  // per lookup; must be above 0
}

// Run analyzes one raw .eml and returns the report. The caller fills in
// job_id, filename and worker_id, which are facts about the job, not the email.
func Run(ctx context.Context, raw []byte, deps Deps) (*pb.Report, error) {
	// An error, not "skip DNS": a report missing checks looks cleaner than it is.
	if deps.Resolver == nil || deps.DNSTimeout <= 0 {
		return nil, errors.New("analyze: Deps needs a Resolver and a DNSTimeout above 0")
	}

	m, err := email.Parse(raw, email.Options{TrustedAuthserv: deps.TrustedAuthserv})
	if err != nil {
		// The error can quote a whole line of the email: megabytes, maybe not
		// UTF-8. It ends up in JobStatus.error, a proto string, so clean it.
		msg := strings.ToValidUTF8(err.Error(), "\uFFFD")
		return nil, errors.New(email.Clip(msg, maxErrorBytes))
	}

	sha := m.RawSHA256 // of the file submitted, whichever email the report is about
	if m.Attached != nil {
		deps.DNSTimeout /= 2 // twice the lookups in the same job timeout
	}
	fs, res, err := score(ctx, m, deps)
	if err != nil {
		return nil, err
	}
	if in := m.Attached; in != nil {
		inFs, inRes, err := score(ctx, in, deps)
		if err != nil {
			return nil, err
		}
		// The higher score wins, so attaching a harmless email to a phishing
		// one hides nothing. On a tie the attached one is the likelier sample.
		about, from := "outer", m.From
		if inRes.Total >= res.Total {
			about, from = "attached", in.From
		}
		note := attachedNote(about, from, inRes.Total, res.Total)
		if about == "attached" {
			m, fs, res = in, inFs, inRes
		}
		fs, res.Points = append(fs, note), append(res.Points, 0)
	}

	return &pb.Report{
		Verdict:       res.Verdict,
		Score:         res.Total,
		Findings:      reportFindings(fs, res.Points),
		Urls:          m.URLs(), // already unique and clipped
		Attachments:   reportAttachments(m.Attachments),
		ReceivedChain: reportHops(m.Received),
		Sha256:        sha,
		AnalyzedAt:    timestamppb.Now(),
	}, nil
}

// score runs every rule on one email: offline rules first, then DNS.
// Points[i] of the result belongs to finding i, so score before sorting.
func score(ctx context.Context, m *email.Message, deps Deps) ([]rules.Finding, rules.Result, error) {
	rs := slices.Concat(rules.All(), rules.DNS(deps.Resolver, deps.DNSTimeout))
	fs, err := Findings(ctx, m, rs) // deduped and capped
	if err != nil {
		return nil, rules.Result{}, err
	}
	return fs, rules.Score(fs), nil
}

// AttachedRuleID marks the note saying which of two emails the report is
// about. Run makes it, not a rule, because it needs both scores.
const AttachedRuleID = "ATTACHED_EMAIL"

func attachedNote(about string, from *email.Address, attached, outer int32) rules.Finding {
	sender := "an unreadable sender"
	if from != nil && from.Address != "" {
		sender = email.Clip(from.Address, maxFieldBytes)
	}
	return rules.Finding{
		RuleID:   AttachedRuleID,
		Severity: pb.Severity_SEVERITY_INFO,
		Description: "Another email is attached to the submitted one. Both were analyzed, and the report is about the one " +
			"with the higher score. In the attached email, an SPF, DKIM or DMARC failure counts, but a pass proves nothing",
		Evidence: fmt.Sprintf("attached email %d, outer email %d; about the %s one, from %s", attached, outer, about, sender),
	}
}

// reportFindings converts to proto and sorts by severity (HIGH first), then
// rule ID. The sort is stable, so repeats of one rule keep email order and
// the same email gives the same order every time (golden tests rely on this).
func reportFindings(fs []rules.Finding, points []int32) []*pb.Finding {
	out := make([]*pb.Finding, len(fs))
	for i, f := range fs {
		out[i] = &pb.Finding{
			RuleId:      f.RuleID,
			Severity:    f.Severity,
			Description: f.Description,
			Evidence:    f.Evidence,
			Points:      points[i],
		}
	}
	slices.SortStableFunc(out, func(a, b *pb.Finding) int {
		// cmp.Or returns the first non-zero result: severity, then rule ID.
		return cmp.Or(
			cmp.Compare(b.Severity, a.Severity), // b before a: higher first
			strings.Compare(a.RuleId, b.RuleId),
		)
	})
	return out
}

// reportAttachments copies the metadata. Magic stays behind: only rules use it.
func reportAttachments(as []email.Attachment) []*pb.Attachment {
	var out []*pb.Attachment
	for _, a := range as {
		out = append(out, &pb.Attachment{
			Filename:    email.Clip(a.Filename, maxFieldBytes),
			ContentType: email.Clip(a.ContentType, maxFieldBytes),
			Sha256:      a.SHA256,
			SizeBytes:   a.Size,
		})
	}
	return out
}

// reportHops copies the Received chain, most recent hop first.
func reportHops(hops []email.ReceivedHop) []*pb.ReceivedHop {
	var out []*pb.ReceivedHop
	for _, h := range hops {
		out = append(out, &pb.ReceivedHop{
			Index: int32(h.Index),
			From:  email.Clip(h.From, maxFieldBytes),
			By:    email.Clip(h.By, maxFieldBytes),
			With:  email.Clip(h.With, maxFieldBytes),
			Ip:    h.IP, // a parsed address, so already short
			Date:  email.Clip(h.Date, maxFieldBytes),
			Raw:   email.Clip(h.Raw, maxHopRawBytes),
		})
	}
	return out
}
