package rules

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"time"

	pb "github.com/AidanL23/phishcheck/gen/go/phishcheck/v1"
	"github.com/AidanL23/phishcheck/internal/email"
)

// DNS rules: whether the sender's domain is set up to send and receive mail.
// They query only the From and Reply-To domains, never a link's hostname: a
// per-recipient name like a8f3k2.evil.net would tell the attacker who opened
// the mail, the same leak as clicking.

// maxDNSDomains bounds the lookups one email can cause: From plus two distinct
// Reply-To domains. Without it, a header listing 1,000 addresses means
// thousands of queries.
const maxDNSDomains = 3

// MaxDNSLookups is the most queries one email can cause: MX, TXT and an
// address lookup for each domain, plus the registered domain's MX when From
// is a subdomain. The worker checks that this many lookups at the configured
// timeout fit inside the job timeout. With an attached email there are two to
// check, and analyze.Run halves the timeout of each lookup.
const MaxDNSLookups = maxDNSDomains*3 + 1

// DNS returns the rules that need the network. They are kept out of All() so
// that All() stays offline. timeout applies to each lookup separately.
func DNS(r Resolver, timeout time.Duration) []Rule {
	return []Rule{senderDomain{resolver: r, timeout: timeout}}
}

// senderDomain is one rule that emits four finding IDs, because they all read
// the same answers. Separate rules would repeat the queries.
type senderDomain struct {
	resolver Resolver
	timeout  time.Duration
}

// ID names the rule group; the findings carry their own, more specific IDs.
func (senderDomain) ID() string { return "SENDER_DOMAIN" }

func (r senderDomain) Check(ctx context.Context, m *email.Message) []Finding {
	var out []Finding
	domains, dropped := senderDomains(m)
	dmarcPass := trustedDMARCPass(m)
	for _, d := range domains {
		out = append(out, r.checkDomain(ctx, d, dmarcPass)...)
	}
	if dropped {
		// Silent skipping would let a bad Reply-To hide behind two harmless ones.
		out = append(out, Finding{
			RuleID:      "DNS_LOOKUP_FAILED",
			Severity:    pb.Severity_SEVERITY_INFO,
			Description: "Some sender domains were not looked up",
			Evidence:    fmt.Sprintf("only the first %d distinct sender domains are checked", maxDNSDomains),
		})
	}
	return out
}

// sender is one domain to look up and the header it came from.
type sender struct {
	header     string // "From" or "Reply-To", for the evidence
	domain     string // ASCII form, no trailing dot
	registered string // the registered domain of domain, in the same form
}

// senderDomains lists the distinct domains to query, From first. It reads only
// From and ReplyTo; m.Links is deliberately never touched here. dropped is true
// when a distinct domain was left out because of maxDNSDomains.
func senderDomains(m *email.Message) (out []sender, dropped bool) {
	add := func(header string, a *email.Address) {
		// No registered domain means an IP literal, "localhost" or junk:
		// nothing public to look up.
		if a == nil || a.RegisteredDomain == "" {
			return
		}
		// DNS is queried in the xn-- form. Domain, not RegisteredDomain: MX and
		// SPF belong to the exact name after the @.
		d := idnHost(a.Domain).ascii
		if slices.ContainsFunc(out, func(s sender) bool { return s.domain == d }) {
			return
		}
		if len(out) == maxDNSDomains {
			dropped = true
			return
		}
		out = append(out, sender{header: header, domain: d, registered: idnHost(a.RegisteredDomain).ascii})
	}
	add("From", m.From)
	for _, a := range m.ReplyTo {
		add("Reply-To", a)
	}
	return out, dropped
}

// checkDomain checks one sender domain. Large senders mail from subdomains
// such as marketing.example.com that have no records of their own, while the
// organization receives mail at example.com (issue #49). Attackers do the
// same with random subdomains of a domain they own, and neither DNS nor DMARC
// can tell the two apart: whoever owns example.com passes DMARC for every
// subdomain of it. What a trusted pass does show is that the mail comes from
// the owner of the registered domain, who could have sent from that domain
// itself and never had these findings. So for a From subdomain with a DMARC
// pass, the registered domain's MX is asked too, and if it has one, NO_MX
// and NXDOMAIN are dropped. The pass must be for this From domain, as
// trustedDMARCPass checks. This only removes findings: checkName runs
// unchanged.
//
// A subdomain with no records at all then has no finding, while one with an
// address but no SPF keeps NO_SPF: NXDOMAIN stands in for the SPF check. That
// is deliberate. Issue #49 asks that such a sender score 0 here, and adding
// NO_SPF would cost only honest mail, as the owner could send from the
// registered domain instead (review of PR #53).
func (r senderDomain) checkDomain(ctx context.Context, s sender, dmarcPass bool) []Finding {
	out := r.checkName(ctx, s)
	// DMARC covers only the From domain. Reply-To shares it only when it
	// names the same domain, and then senderDomains has kept just the From.
	if s.header != "From" || !dmarcPass || s.registered == s.domain || !slices.ContainsFunc(out, noMailServer) {
		return out
	}
	mx, err := lookupWithTimeout(ctx, r.timeout, s.registered+".", r.resolver.LookupMX)
	if !definitive(err) {
		// Unknown, so the exact name's findings stand, as they did before.
		return append(out, s.finding("DNS_LOOKUP_FAILED", pb.Severity_SEVERITY_INFO,
			"A DNS lookup failed, so this domain was not fully checked",
			fmt.Sprintf("MX lookup for %q: %s", clipAddress(s.registered), dnsReason(err))))
	}
	if len(mx) == 0 {
		return out
	}
	return slices.DeleteFunc(out, noMailServer)
}

// trustedDMARCPass reports whether the topmost trusted Authentication-Results
// header says dmarc=pass for the From address's registered domain, and no
// trusted one gives another DMARC result. A pass checked against another From
// header (a message can carry two) proves nothing about this one, nor does a
// pass with no header.from. Only the topmost can pass, because a pass here
// removes findings: the receiving server adds its header above the ones the
// message came with, so a lower one claiming its authserv-id may be the
// sender's, and Gmail writes its own right above the sender's headers, so no
// Received field tells them apart (review of PR #53). A server that writes
// DMARC in a lower header of its own (OpenDMARC under OpenDKIM) gets no pass:
// its findings stay, as on main. A lower fail still counts: forging one only
// hurts the sender. A pass in an encoded header or an attached email is
// no proof (see email.AuthResult.PassUnproven).
func trustedDMARCPass(m *email.Message) bool {
	if m.From == nil || m.From.RegisteredDomain == "" {
		return false
	}
	top := true // no trusted header seen yet
	for _, ar := range m.AuthResults {
		if !ar.Trusted {
			continue
		}
		if top && (ar.DMARC != "pass" || ar.PassUnproven) {
			return false
		}
		top = false
		if ar.DMARC != "" && (ar.DMARC != "pass" || ar.DMARCNotPass || !dmarcFromIs(ar.DMARCFrom, m.From.RegisteredDomain)) {
			return false
		}
	}
	return !top
}

// dmarcFromIs reports whether header.from is under the registered domain
// own, as DMARC's relaxed alignment counts it.
func dmarcFromIs(headerFrom, own string) bool {
	rd, err := email.RegisteredDomain(headerFrom)
	return err == nil && sameDomain(rd, own)
}

// noMailServer matches the findings that say the domain can't receive mail.
func noMailServer(f Finding) bool {
	return f.RuleID == "SENDER_DOMAIN_NXDOMAIN" || f.RuleID == "SENDER_DOMAIN_NO_MX"
}

// checkName looks up the exact name. Only a definite "not found" counts against
// it; a timeout or server failure is reported but never treated as evidence.
func (r senderDomain) checkName(ctx context.Context, s sender) []Finding {
	// Go's resolver answers "not found" for a name it rejects without sending
	// a query, which would read as a real NXDOMAIN. Never ask about such names.
	if !validDNSName(s.domain) {
		return []Finding{s.finding("DNS_LOOKUP_FAILED", pb.Severity_SEVERITY_INFO,
			"A DNS lookup was skipped, so this domain was not checked",
			"not a valid DNS name, so it was not looked up")}
	}
	// The trailing dot stops the resolver appending the machine's search
	// suffixes, which could make a nonexistent domain appear to resolve.
	name := s.domain + "."
	var out []Finding

	mx, mxErr := lookupWithTimeout(ctx, r.timeout, name, r.resolver.LookupMX)
	txt, txtErr := lookupWithTimeout(ctx, r.timeout, name, r.resolver.LookupTXT)

	// Addresses only matter when there is no MX: mail then falls back to them.
	var hosts []string
	var hostErr error
	noMX := len(mx) == 0 && definitive(mxErr)
	if noMX {
		hosts, hostErr = lookupWithTimeout(ctx, r.timeout, name, r.resolver.LookupHost)
	}

	for _, l := range []struct {
		kind string
		err  error
	}{{"MX", mxErr}, {"TXT", txtErr}, {"address", hostErr}} {
		if !definitive(l.err) {
			out = append(out, s.finding("DNS_LOOKUP_FAILED", pb.Severity_SEVERITY_INFO,
				"A DNS lookup failed, so this domain was not fully checked",
				fmt.Sprintf("%s lookup: %s", l.kind, dnsReason(l.err))))
		}
	}

	// All three came back not found. One alone proves nothing: a real domain
	// with no MX record gets the same answer for MX. Go reports a name that
	// doesn't exist and one with no records the same way, so the description
	// claims only the missing records.
	if noMX && len(hosts) == 0 && definitive(hostErr) && len(txt) == 0 && definitive(txtErr) {
		return append(out, s.finding("SENDER_DOMAIN_NXDOMAIN", pb.Severity_SEVERITY_HIGH,
			"Sender domain has no MX, address or TXT records, so it may not exist",
			"no MX, address or TXT records"))
	}

	switch {
	case noMX && len(hosts) > 0:
		out = append(out, s.finding("SENDER_DOMAIN_NO_MX", pb.Severity_SEVERITY_MEDIUM,
			"Sender domain has no mail server record", "no MX, has an address record"))
	case noMX && definitive(hostErr):
		out = append(out, s.finding("SENDER_DOMAIN_NO_MX", pb.Severity_SEVERITY_HIGH,
			"Sender domain has no mail server record", "no MX, no address record"))
	}
	// If the address lookup failed, neither case matches: severity is unknown.
	// The HIGH case does not wait for the TXT lookup: it rests on the MX and
	// address answers alone, and a domain with neither cannot receive mail.

	if definitive(txtErr) && !slices.ContainsFunc(txt, isSPF) {
		out = append(out, s.finding("SENDER_DOMAIN_NO_SPF", pb.Severity_SEVERITY_MEDIUM,
			"Sender domain publishes no SPF record, so it does not say which servers may send for it",
			"no v=spf1 TXT record"))
	}
	return out
}

// validDNSName reports whether name is one Go's resolver will really query. It
// copies the rules of isDomainName in Go's net package, which answers "not
// found" locally for any other name: letters, digits, "-" and "_" in labels of
// 1 to 63 bytes, no label starting or ending with "-", at most 253 bytes, and
// not all digits. A name whose IDNA conversion failed is still Unicode here.
func validDNSName(name string) bool {
	if name == "" || len(name) > 253 {
		return false
	}
	nonNumeric := false
	for _, label := range strings.Split(name, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			switch {
			case c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '-' || c == '_':
				nonNumeric = true
			case c >= '0' && c <= '9':
			default:
				return false
			}
		}
	}
	return nonNumeric
}

// finding prefixes the evidence with the header and domain it is about.
func (s sender) finding(id string, sev pb.Severity, desc, detail string) Finding {
	return Finding{
		RuleID:      id,
		Severity:    sev,
		Description: desc,
		ReplyTo:     s.header != "From",
		Evidence:    fmt.Sprintf("%s domain %q: %s", s.header, clipAddress(s.domain), detail),
	}
}

// lookupWithTimeout gives each query its own deadline, so one slow lookup
// can't use up the time of the others.
func lookupWithTimeout[T any](ctx context.Context, timeout time.Duration, name string,
	lookup func(context.Context, string) ([]T, error)) ([]T, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return lookup(ctx, name)
}

// definitive reports whether the resolver gave a real answer: success, or
// "no such record". Anything else means we don't know.
func definitive(err error) bool {
	var dnsErr *net.DNSError
	return err == nil || (errors.As(err, &dnsErr) && dnsErr.IsNotFound)
}

// dnsReason drops the name and server address from a DNS error: the server is
// internal detail that doesn't belong in a report, and it differs per machine.
func dnsReason(err error) string {
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return dnsErr.Err
	}
	return err.Error()
}

// isSPF matches "v=spf1" as a whole word, so "v=spf10" doesn't count.
func isSPF(record string) bool {
	version, _, _ := strings.Cut(record, " ")
	return strings.EqualFold(version, "v=spf1")
}
