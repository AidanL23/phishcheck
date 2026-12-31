package rules

import (
	"context"
	"fmt"
	"slices"
	"strings"

	pb "github.com/AidanL23/phishcheck/gen/go/phishcheck/v1"
	"github.com/AidanL23/phishcheck/internal/email"
)

// Auth rules: what Authentication-Results headers say about SPF, DKIM and DMARC.
// Only a header whose authserv-id matches PHISHCHECK_TRUSTED_AUTHSERV is
// believed; anyone can add an A-R header claiming "pass" before the mail
// reaches your server.

// authFail fires when a trusted header reports a failing result for one
// method. The three fail rules differ only in data, so they share this type.
type authFail struct {
	id     string
	method string // as the header spells it, for the evidence
	sev    pb.Severity
	desc   string
	result func(email.AuthResult) string // picks this rule's method from the parsed header
	fails  []string                      // results that count as failing; anything else stays quiet
}

func (r authFail) ID() string { return r.id }

func (r authFail) Check(_ context.Context, m *email.Message) []Finding {
	var out []Finding
	for _, ar := range m.AuthResults {
		if !ar.Trusted || !slices.Contains(r.fails, r.result(ar)) {
			continue
		}
		out = append(out, Finding{
			RuleID:      r.id,
			Severity:    r.sev,
			Description: r.desc,
			Evidence:    r.method + "=" + r.result(ar) + "; header: " + arEvidence(ar),
		})
	}
	return out
}

// DMARC fail is HIGH: the From domain's owner published a policy and this
// mail broke it. temperror/permerror are not fails, since they say nothing about the sender.
// A fail counts beside a pass in the same header: with two From headers, a
// pass for one doesn't excuse a fail for the other (review of PR #53).
var authDMARCFail = authFail{
	id:     "AUTH_DMARC_FAIL",
	method: "dmarc",
	sev:    pb.Severity_SEVERITY_HIGH,
	desc:   "Trusted Authentication-Results reports DMARC fail: the From domain did not authorize this mail",
	result: func(ar email.AuthResult) string {
		if ar.DMARCFailed {
			return "fail"
		}
		return ar.DMARC
	},
	fails: []string{"fail"},
}

// softfail counts: it's the domain owner saying "probably not us".
var authSPFFail = authFail{
	id:     "AUTH_SPF_FAIL",
	method: "spf",
	sev:    pb.Severity_SEVERITY_MEDIUM,
	desc:   "Trusted Authentication-Results reports SPF fail or softfail: the sending server is not allowed to send for this domain",
	result: func(ar email.AuthResult) string { return ar.SPF },
	fails:  []string{"fail", "softfail"},
}

// The parser already keeps "pass" if any signature passed, so "fail" here
// means no DKIM signature on the mail verified.
var authDKIMFail = authFail{
	id:     "AUTH_DKIM_FAIL",
	method: "dkim",
	sev:    pb.Severity_SEVERITY_MEDIUM,
	desc:   "Trusted Authentication-Results reports DKIM fail: the signature did not verify, so the mail may have been altered or forged",
	result: func(ar email.AuthResult) string { return ar.DKIM },
	fails:  []string{"fail"},
}

// authSenderUnverified fires when the trusted server checked SPF, DKIM and
// DMARC and none of them backs up the From domain (#69). A forged domain that
// never published a DMARC record gives dmarc=none, not a fail, so the fail
// rules above say nothing about it. MEDIUM, worth 15: small honest senders are
// set up this badly too, so it takes another problem to reach SUSPICIOUS (see
// sameProblem). LOW
// when another domain's DKIM passed, as mail services sign for customers who
// set nothing up.
type authSenderUnverified struct{}

func (authSenderUnverified) ID() string { return "AUTH_SENDER_UNVERIFIED" }

func (r authSenderUnverified) Check(_ context.Context, m *email.Message) []Finding {
	// No registered domain (a copier's "scan@printers") can't be verified.
	if m.From == nil || m.From.RegisteredDomain == "" {
		return nil
	}
	// The topmost trusted header only, as in TrustedDMARCPass.
	i := slices.IndexFunc(m.AuthResults, func(ar email.AuthResult) bool { return ar.Trusted })
	if i < 0 {
		return nil
	}
	ar := m.AuthResults[i]
	// Microsoft writes no SPF result for mail inside one organization, and
	// dmarc=bestguesspass when SPF or DKIM passed without a DMARC record.
	// Gmail writes no DMARC result without a record, so it stays quiet there.
	// No DKIM result means it is in another header, or wasn't checked: an
	// unsigned mail gets dkim=none.
	if ar.SPF == "" || ar.DKIM == "" || ar.DMARC != "none" {
		return nil
	}
	// A domain the header doesn't name may well be this one.
	backsFrom := func(d string) bool { return d == "" || dmarcFromIs(d, m.From.RegisteredDomain) }
	if slices.ContainsFunc(ar.SPFPassed, backsFrom) || slices.ContainsFunc(ar.DKIMPassed, backsFrom) ||
		slices.ContainsFunc(ar.Unchecked, backsFrom) { // it might have passed
		return nil
	}
	f := Finding{
		RuleID:      r.ID(),
		Severity:    pb.Severity_SEVERITY_MEDIUM,
		Description: "Nothing shows this mail is from the From domain: SPF and DKIM didn't pass for it, and it has no DMARC policy",
		Evidence:    fmt.Sprintf("spf=%s, dkim=%s, dmarc=%s; header: %s", clipAddress(ar.SPF), clipAddress(ar.DKIM), ar.DMARC, arEvidence(ar)),
	}
	if len(ar.DKIMPassed) > 0 {
		f.Severity = pb.Severity_SEVERITY_LOW
		f.Description = "Only another domain signed this mail: SPF and DKIM didn't pass for the From domain, and it has no DMARC policy"
	}
	return []Finding{f}
}

// authResultsUntrusted reports each A-R header the analyzer did not believe,
// with its claims as evidence, so an analyst sees a forged "dmarc=pass" instead
// of it silently vanishing. INFO: an untrusted header is normal (every hop can
// add one), so it never adds to the score.
type authResultsUntrusted struct{}

func (authResultsUntrusted) ID() string { return "AUTH_RESULTS_UNTRUSTED" }

func (r authResultsUntrusted) Check(_ context.Context, m *email.Message) []Finding {
	var out []Finding
	for _, ar := range m.AuthResults {
		if ar.Trusted {
			continue
		}
		out = append(out, Finding{
			RuleID:      r.ID(),
			Severity:    pb.Severity_SEVERITY_INFO,
			Description: "Authentication-Results header not from the trusted server; its SPF/DKIM/DMARC claims were ignored",
			Evidence:    arEvidence(ar),
		})
	}
	return out
}

// authResultsMissing notes that no server recorded any SPF/DKIM/DMARC result,
// so the auth rules had nothing to check. INFO, not evidence of phishing:
// mail exported from some clients simply has no such header.
type authResultsMissing struct{}

func (authResultsMissing) ID() string { return "AUTH_RESULTS_MISSING" }

func (r authResultsMissing) Check(_ context.Context, m *email.Message) []Finding {
	if len(m.AuthResults) > 0 {
		return nil
	}
	return []Finding{{
		RuleID:      r.ID(),
		Severity:    pb.Severity_SEVERITY_INFO,
		Description: "No Authentication-Results header, so SPF, DKIM and DMARC could not be checked",
		Evidence:    "no Authentication-Results header", // fixed text so the report line isn't blank
	}}
}

// arEvidence is the header as received. Parse already makes Raw valid UTF-8;
// ToValidUTF8 repeats it so evidence from a hand-built Message is safe too,
// since invalid UTF-8 in a proto string fails proto.Marshal on Day 5.
func arEvidence(ar email.AuthResult) string {
	return strings.ToValidUTF8(ar.Raw, "\uFFFD")
}
