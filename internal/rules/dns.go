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
	for _, d := range senderDomains(m) {
		out = append(out, r.checkDomain(ctx, d)...)
	}
	return out
}

// sender is one domain to look up and the header it came from.
type sender struct {
	header string // "From" or "Reply-To", for the evidence
	domain string // ASCII form, no trailing dot
}

// senderDomains lists the distinct domains to query, From first. It reads only
// From and ReplyTo; m.Links is deliberately never touched here.
func senderDomains(m *email.Message) []sender {
	var out []sender
	add := func(header string, a *email.Address) {
		// No registered domain means an IP literal, "localhost" or junk:
		// nothing public to look up.
		if a == nil || a.RegisteredDomain == "" || len(out) == maxDNSDomains {
			return
		}
		// DNS is queried in the xn-- form. Domain, not RegisteredDomain: MX and
		// SPF belong to the exact name after the @.
		d := idnHost(a.Domain).ascii
		if slices.ContainsFunc(out, func(s sender) bool { return s.domain == d }) {
			return
		}
		out = append(out, sender{header: header, domain: d})
	}
	add("From", m.From)
	for _, a := range m.ReplyTo {
		add("Reply-To", a)
	}
	return out
}

// checkDomain looks up one domain. Only a definite "not found" counts against
// it; a timeout or server failure is reported but never treated as evidence.
func (r senderDomain) checkDomain(ctx context.Context, s sender) []Finding {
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
	// with no MX record gets the same answer for MX.
	if noMX && len(hosts) == 0 && definitive(hostErr) && len(txt) == 0 && definitive(txtErr) {
		return append(out, s.finding("SENDER_DOMAIN_NXDOMAIN", pb.Severity_SEVERITY_HIGH,
			"Sender domain does not appear to exist in DNS",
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

	if definitive(txtErr) && !slices.ContainsFunc(txt, isSPF) {
		out = append(out, s.finding("SENDER_DOMAIN_NO_SPF", pb.Severity_SEVERITY_MEDIUM,
			"Sender domain publishes no SPF record, so it does not say which servers may send for it",
			"no v=spf1 TXT record"))
	}
	return out
}

// finding prefixes the evidence with the header and domain it is about.
func (s sender) finding(id string, sev pb.Severity, desc, detail string) Finding {
	return Finding{
		RuleID:      id,
		Severity:    sev,
		Description: desc,
		Evidence:    fmt.Sprintf("%s domain %q: %s", s.header, s.domain, detail),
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
