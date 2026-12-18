package rules

import (
	"context"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	pb "github.com/AidanL23/phishcheck/gen/go/phishcheck/v1"
	"github.com/AidanL23/phishcheck/internal/dnstest"
	"github.com/AidanL23/phishcheck/internal/email"
)

// senderAddr builds an Address the way the parser does for a plain domain.
func senderAddr(domain string) *email.Address {
	return &email.Address{Address: "x@" + domain, Domain: domain, RegisteredDomain: domain}
}

// dnsMsg is a message from one domain with the given Reply-To domains.
func dnsMsg(from string, replyTo ...string) *email.Message {
	m := &email.Message{From: senderAddr(from)}
	for _, d := range replyTo {
		m.ReplyTo = append(m.ReplyTo, senderAddr(d))
	}
	return m
}

func spf(domain string) map[string][]string {
	return map[string][]string{domain: {"v=spf1 -all"}}
}

func mx(domain string) map[string][]*net.MX {
	return map[string][]*net.MX{domain: {{Host: "mail." + domain + ".", Pref: 10}}}
}

// failing makes one lookup type fail with err and leaves the rest to the fake.
type failing struct {
	*dnstest.Resolver
	mx, txt, host error
}

func (f failing) LookupMX(ctx context.Context, n string) ([]*net.MX, error) {
	if f.mx != nil {
		return nil, f.mx
	}
	return f.Resolver.LookupMX(ctx, n)
}

func (f failing) LookupTXT(ctx context.Context, n string) ([]string, error) {
	if f.txt != nil {
		return nil, f.txt
	}
	return f.Resolver.LookupTXT(ctx, n)
}

func (f failing) LookupHost(ctx context.Context, n string) ([]string, error) {
	if f.host != nil {
		return nil, f.host
	}
	return f.Resolver.LookupHost(ctx, n)
}

// recording notes every name asked about. Names arrive with a trailing dot.
type recording struct {
	Resolver
	mu    sync.Mutex
	names []string
}

func (r *recording) note(n string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.names = append(r.names, strings.TrimSuffix(n, "."))
}

func (r *recording) LookupMX(ctx context.Context, n string) ([]*net.MX, error) {
	r.note(n)
	return r.Resolver.LookupMX(ctx, n)
}

func (r *recording) LookupTXT(ctx context.Context, n string) ([]string, error) {
	r.note(n)
	return r.Resolver.LookupTXT(ctx, n)
}

func (r *recording) LookupHost(ctx context.Context, n string) ([]string, error) {
	r.note(n)
	return r.Resolver.LookupHost(ctx, n)
}

// blocking never answers until its context ends, like a blackholed resolver.
type blocking struct{}

func (blocking) wait(ctx context.Context, n string) error {
	<-ctx.Done()
	return dnstest.Timeout(n)
}

func (b blocking) LookupMX(ctx context.Context, n string) ([]*net.MX, error) {
	return nil, b.wait(ctx, n)
}

func (b blocking) LookupTXT(ctx context.Context, n string) ([]string, error) {
	return nil, b.wait(ctx, n)
}

func (b blocking) LookupHost(ctx context.Context, n string) ([]string, error) {
	return nil, b.wait(ctx, n)
}

// ids lists "RULE_ID:SEVERITY" for each finding, in order.
func ids(fs []Finding) []string {
	var out []string
	for _, f := range fs {
		out = append(out, f.RuleID+":"+strings.TrimPrefix(f.Severity.String(), "SEVERITY_"))
	}
	return out
}

func runDNS(t *testing.T, r Resolver, timeout time.Duration, m *email.Message) []Finding {
	t.Helper()
	return DNS(r, timeout)[0].Check(context.Background(), m)
}

// TestSenderDomainDNS pins what each DNS answer does to the findings. The rows
// that matter most are the failures: a timeout or SERVFAIL must give only
// DNS_LOOKUP_FAILED, which scores 0, so DNS trouble can never raise a verdict.
func TestSenderDomainDNS(t *testing.T) {
	const d = "evil.test"
	timeout := dnstest.Timeout(d)
	servfail := &net.DNSError{Err: "server misbehaving", Name: d, IsTemporary: true}
	healthy := &dnstest.Resolver{MX: mx(d), TXT: spf(d)}

	tests := []struct {
		name  string
		r     Resolver
		want  []string
		score int32 // total after scoring
	}{
		{"healthy domain", healthy, nil, 0},
		{"nothing exists", &dnstest.Resolver{}, []string{"SENDER_DOMAIN_NXDOMAIN:HIGH"}, 30},
		{"no MX but an address", &dnstest.Resolver{TXT: spf(d), Hosts: map[string][]string{d: {"192.0.2.1"}}},
			[]string{"SENDER_DOMAIN_NO_MX:MEDIUM"}, 10},
		{"no MX and no address", &dnstest.Resolver{TXT: spf(d)},
			[]string{"SENDER_DOMAIN_NO_MX:HIGH"}, 20},
		{"v=spf10 is not SPF", &dnstest.Resolver{MX: mx(d), TXT: map[string][]string{d: {"v=spf10 -all"}}},
			[]string{"SENDER_DOMAIN_NO_SPF:MEDIUM"}, 10},

		// Failures: INFO only, never scored.
		{"MX timeout", failing{Resolver: healthy, mx: timeout},
			[]string{"DNS_LOOKUP_FAILED:INFO"}, 0},
		{"TXT timeout", failing{Resolver: healthy, txt: timeout},
			[]string{"DNS_LOOKUP_FAILED:INFO"}, 0},
		{"TXT SERVFAIL", failing{Resolver: healthy, txt: servfail},
			[]string{"DNS_LOOKUP_FAILED:INFO"}, 0},
		{"every lookup times out", failing{Resolver: &dnstest.Resolver{}, mx: timeout, txt: timeout, host: timeout},
			[]string{"DNS_LOOKUP_FAILED:INFO", "DNS_LOOKUP_FAILED:INFO"}, 0},
		{"no MX, address lookup times out", failing{Resolver: &dnstest.Resolver{TXT: spf(d)}, host: timeout},
			[]string{"DNS_LOOKUP_FAILED:INFO"}, 0},
		// With one lookup failed, not everything came back "not found", so it
		// is not NXDOMAIN; only the answers we did get count.
		{"nothing exists but TXT times out", failing{Resolver: &dnstest.Resolver{}, txt: timeout},
			[]string{"DNS_LOOKUP_FAILED:INFO", "SENDER_DOMAIN_NO_MX:HIGH"}, 20},
		{"nothing exists but MX times out", failing{Resolver: &dnstest.Resolver{}, mx: timeout},
			[]string{"DNS_LOOKUP_FAILED:INFO", "SENDER_DOMAIN_NO_SPF:MEDIUM"}, 10},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := runDNS(t, tt.r, time.Second, dnsMsg(d))
			if !slices.Equal(ids(got), tt.want) {
				t.Fatalf("findings = %v, want %v", ids(got), tt.want)
			}
			if res := Score(got); res.Total != tt.score {
				t.Errorf("score = %d, want %d", res.Total, tt.score)
			}
		})
	}
}

// A failed lookup alone must leave the verdict CLEAN.
func TestDNSFailureNeverRaisesVerdict(t *testing.T) {
	timeout := dnstest.Timeout("evil.test")
	r := failing{Resolver: &dnstest.Resolver{}, mx: timeout, txt: timeout, host: timeout}
	res := Score(runDNS(t, r, time.Second, dnsMsg("evil.test", "other.test")))
	if res.Total != 0 || res.Verdict != pb.Verdict_VERDICT_CLEAN {
		t.Fatalf("score %d, verdict %v; want 0 and CLEAN", res.Total, res.Verdict)
	}
}

// The timeout applies to each lookup, and a lookup that hits it is a failure
// (INFO), not a "not found".
func TestDNSTimeoutIsEnforcedPerLookup(t *testing.T) {
	start := time.Now()
	got := runDNS(t, blocking{}, 20*time.Millisecond, dnsMsg("evil.test"))
	if took := time.Since(start); took > 2*time.Second {
		t.Fatalf("took %s; the 20ms timeout was not applied", took)
	}
	want := []string{"DNS_LOOKUP_FAILED:INFO", "DNS_LOOKUP_FAILED:INFO"} // MX and TXT; no address lookup without a definitive MX answer
	if !slices.Equal(ids(got), want) {
		t.Fatalf("findings = %v, want %v", ids(got), want)
	}
	if Score(got).Total != 0 {
		t.Error("timeouts must score 0")
	}
}

// If the job's own context ends, the rule reports failures and never an
// accusation.
func TestDNSContextExpired(t *testing.T) {
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	got := DNS(&dnstest.Resolver{MX: mx("evil.test"), TXT: spf("evil.test")}, time.Second)[0].
		Check(ctx, dnsMsg("evil.test"))
	if len(got) == 0 {
		t.Fatal("want DNS_LOOKUP_FAILED findings")
	}
	for _, f := range got {
		if f.RuleID != "DNS_LOOKUP_FAILED" || f.Severity != pb.Severity_SEVERITY_INFO {
			t.Errorf("got %s %v, want only INFO DNS_LOOKUP_FAILED", f.RuleID, f.Severity)
		}
	}
}

// Go's resolver says "not found" for names it rejects without querying, which
// would read as NXDOMAIN. They are skipped with an INFO note instead.
func TestDNSInvalidNamesAreNotLookedUp(t *testing.T) {
	for _, name := range []string{
		"foo$bar.com",
		"has space.com",
		strings.Repeat("a", 64) + ".com",
		strings.Repeat("a.", 130) + "com",
		"a..com",
		"-evil.com", // a label may not start with a hyphen
		"evil-.com", // or end with one
		"123.456",   // all digits
		strings.Repeat("a", 254),
	} {
		t.Run(fmt.Sprintf("%.20q", name), func(t *testing.T) {
			rec := &recording{Resolver: &dnstest.Resolver{}}
			got := runDNS(t, rec, time.Second, dnsMsg(name))
			if len(rec.names) != 0 {
				t.Errorf("queried %v; an invalid name must not be sent to the resolver", rec.names)
			}
			if want := []string{"DNS_LOOKUP_FAILED:INFO"}; !slices.Equal(ids(got), want) {
				t.Errorf("findings = %v, want %v", ids(got), want)
			}
		})
	}
}

// A valid internationalized domain is a real name: it is queried in xn-- form.
func TestDNSQueriesIDNsAsPunycode(t *testing.T) {
	rec := &recording{Resolver: &dnstest.Resolver{}}
	runDNS(t, rec, time.Second, dnsMsg("p\u0430ypal.com")) // Cyrillic a
	if len(rec.names) == 0 || rec.names[0] != "xn--pypal-4ve.com" {
		t.Errorf("queried %v, want xn--pypal-4ve.com", rec.names)
	}
}

// Go's resolver does query a name with an underscore, so it is not skipped.
func TestDNSQueriesUnderscoreNames(t *testing.T) {
	rec := &recording{Resolver: &dnstest.Resolver{}}
	runDNS(t, rec, time.Second, dnsMsg("my_host.example.com"))
	if len(rec.names) == 0 {
		t.Error("my_host.example.com was not queried")
	}
}

// Only From and Reply-To domains are queried, each once, at most three.
func TestDNSWhichDomainsAreQueried(t *testing.T) {
	healthy := func() *recording {
		return &recording{Resolver: &dnstest.Resolver{
			MX:  map[string][]*net.MX{"a.test": {{Host: "m."}}, "b.test": {{Host: "m."}}, "c.test": {{Host: "m."}}, "d.test": {{Host: "m."}}},
			TXT: map[string][]string{"a.test": {"v=spf1 -all"}, "b.test": {"v=spf1 -all"}, "c.test": {"v=spf1 -all"}, "d.test": {"v=spf1 -all"}},
		}}
	}

	t.Run("duplicates are looked up once and add no note", func(t *testing.T) {
		rec := healthy()
		got := runDNS(t, rec, time.Second, dnsMsg("a.test", "a.test", "b.test", "b.test"))
		if len(got) != 0 {
			t.Errorf("findings = %v, want none", ids(got))
		}
		want := []string{"a.test", "a.test", "b.test", "b.test"} // MX and TXT for two domains
		if !slices.Equal(rec.names, want) {
			t.Errorf("queried %v, want %v", rec.names, want)
		}
	})

	t.Run("a fourth distinct domain is dropped with an INFO note", func(t *testing.T) {
		rec := healthy()
		got := runDNS(t, rec, time.Second, dnsMsg("a.test", "b.test", "c.test", "d.test"))
		if slices.Contains(rec.names, "d.test") {
			t.Errorf("queried %v; d.test is past the limit", rec.names)
		}
		if want := []string{"DNS_LOOKUP_FAILED:INFO"}; !slices.Equal(ids(got), want) {
			t.Fatalf("findings = %v, want %v", ids(got), want)
		}
		if !strings.Contains(got[0].Evidence, "first 3") {
			t.Errorf("evidence %q does not say what was skipped", got[0].Evidence)
		}
		if Score(got).Total != 0 {
			t.Error("the note must score 0")
		}
	})

	t.Run("exactly three domains add no note", func(t *testing.T) {
		got := runDNS(t, healthy(), time.Second, dnsMsg("a.test", "b.test", "c.test"))
		if len(got) != 0 {
			t.Errorf("findings = %v, want none", ids(got))
		}
	})
}

// subMsg is a message from a subdomain, with the registered domain the parser
// would give it and a trusted Authentication-Results header with this DMARC
// result ("" for none).
func subMsg(domain, registered, dmarc string) *email.Message {
	m := &email.Message{From: &email.Address{Address: "x@" + domain, Domain: domain, RegisteredDomain: registered}}
	if dmarc != "" {
		m.AuthResults = []email.AuthResult{{AuthservID: "mx.example", DMARC: dmarc, DMARCFrom: domain, Trusted: true}}
	}
	return m
}

// A From subdomain with no records of its own and a trusted DMARC pass is
// judged by its registered domain: if that has an MX, NO_MX and NXDOMAIN are
// dropped (issue #49). Everything else is as for any other domain.
func TestDNSSubdomainOfMailDomain(t *testing.T) {
	const sub, org = "news.brand.test", "brand.test"
	orgMX := mx(org)
	addr := map[string][]string{sub: {"192.0.2.1"}}
	tests := []struct {
		name    string
		r       Resolver
		want    []string
		queries []string
	}{
		// NXDOMAIN returns before the SPF check, so nothing is left. Main
		// scores the same answers 30.
		{"nothing on the subdomain, registered has MX", &dnstest.Resolver{MX: orgMX},
			nil, []string{sub, sub, sub, org}},
		{"no MX, no address, has SPF", &dnstest.Resolver{MX: orgMX, TXT: spf(sub)},
			nil, []string{sub, sub, sub, org}},
		{"no MX but an address, no SPF", &dnstest.Resolver{MX: orgMX, Hosts: addr},
			[]string{"SENDER_DOMAIN_NO_SPF:MEDIUM"}, []string{sub, sub, sub, org}},
		{"registered has no MX either", &dnstest.Resolver{Hosts: map[string][]string{org: {"192.0.2.1"}}},
			[]string{"SENDER_DOMAIN_NXDOMAIN:HIGH"}, []string{sub, sub, sub, org}},
		{"registered MX lookup times out", failing{Resolver: &dnstest.Resolver{Err: map[string]error{org: dnstest.Timeout(org)}}},
			[]string{"SENDER_DOMAIN_NXDOMAIN:HIGH", "DNS_LOOKUP_FAILED:INFO"}, []string{sub, sub, sub, org}},
		// No extra lookup when nothing needs explaining.
		{"subdomain has its own MX", &dnstest.Resolver{MX: mx(sub), TXT: spf(sub)},
			nil, []string{sub, sub}},
		{"subdomain has MX but no SPF", &dnstest.Resolver{MX: mx(sub)},
			[]string{"SENDER_DOMAIN_NO_SPF:MEDIUM"}, []string{sub, sub}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := &recording{Resolver: tt.r}
			got := runDNS(t, rec, time.Second, subMsg(sub, org, "pass"))
			if !slices.Equal(ids(got), tt.want) {
				t.Errorf("findings = %v, want %v", ids(got), tt.want)
			}
			if !slices.Equal(rec.names, tt.queries) {
				t.Errorf("queried %v, want %v", rec.names, tt.queries)
			}
		})
	}

	t.Run("a registered domain is not asked twice", func(t *testing.T) {
		rec := &recording{Resolver: &dnstest.Resolver{}}
		got := runDNS(t, rec, time.Second, subMsg(org, org, "pass"))
		if want := []string{"SENDER_DOMAIN_NXDOMAIN:HIGH"}; !slices.Equal(ids(got), want) {
			t.Errorf("findings = %v, want %v", ids(got), want)
		}
		if want := []string{org, org, org}; !slices.Equal(rec.names, want) {
			t.Errorf("queried %v, want %v (MX, TXT, address)", rec.names, want)
		}
	})

	t.Run("the failure evidence names the registered domain", func(t *testing.T) {
		r := &dnstest.Resolver{Err: map[string]error{org: dnstest.Timeout(org)}}
		got := runDNS(t, r, time.Second, subMsg(sub, org, "pass"))
		last := got[len(got)-1]
		if want := `From domain "news.brand.test": MX lookup for "brand.test": i/o timeout`; last.Evidence != want {
			t.Errorf("evidence = %q, want %q", last.Evidence, want)
		}
	})
}

// Without a trusted DMARC pass on its own, the subdomain is judged as main
// judged it, and the registered domain is never asked.
func TestDNSSubdomainWithoutDMARCPass(t *testing.T) {
	const sub, org = "news.brand.test", "brand.test"
	r := &dnstest.Resolver{MX: mx(org)} // nothing on the subdomain
	untrusted := subMsg(sub, org, "pass")
	untrusted.AuthResults[0].Trusted = false
	mixed := subMsg(sub, org, "pass")
	mixed.AuthResults = append(mixed.AuthResults, email.AuthResult{DMARC: "fail", Trusted: true})
	// Only the topmost trusted header can pass: a lower one may be the
	// sender's own, written as the receiving server's (review of PR #53).
	passBelow := subMsg(sub, org, "pass")
	passBelow.AuthResults = append([]email.AuthResult{{SPF: "pass", Trusted: true}}, passBelow.AuthResults...)
	// DMARC judged another From header: a message can carry two (review).
	otherFrom := subMsg(sub, org, "pass")
	otherFrom.AuthResults[0].DMARCFrom = "attacker.test"
	noHeaderFrom := subMsg(sub, org, "pass")
	noHeaderFrom.AuthResults[0].DMARCFrom = ""
	for name, m := range map[string]*email.Message{
		"no Authentication-Results":            subMsg(sub, org, ""),
		"untrusted pass":                       untrusted,
		"trusted fail":                         subMsg(sub, org, "fail"),
		"trusted none":                         subMsg(sub, org, "none"),
		"one trusted pass, one trusted fail":   mixed,
		"pass below a trusted spf-only header": passBelow,
		"pass for another From domain":         otherFrom,
		"pass without header.from":             noHeaderFrom,
	} {
		t.Run(name, func(t *testing.T) {
			rec := &recording{Resolver: r}
			got := runDNS(t, rec, time.Second, m)
			if want := []string{"SENDER_DOMAIN_NXDOMAIN:HIGH"}; !slices.Equal(ids(got), want) {
				t.Errorf("findings = %v, want %v", ids(got), want)
			}
			if slices.Contains(rec.names, org) {
				t.Errorf("queried %v; the registered domain must not be asked", rec.names)
			}
		})
	}

	// DMARC says nothing about Reply-To, even when From passes.
	t.Run("Reply-To subdomain", func(t *testing.T) {
		m := dnsMsg("other.test")
		m.ReplyTo = []*email.Address{subMsg(sub, org, "").From}
		m.AuthResults = []email.AuthResult{{DMARC: "pass", DMARCFrom: "other.test", Trusted: true}}
		rec := &recording{Resolver: &dnstest.Resolver{
			MX:  map[string][]*net.MX{org: {{Host: "m."}}, "other.test": {{Host: "m."}}},
			TXT: spf("other.test"),
		}}
		got := runDNS(t, rec, time.Second, m)
		if want := []string{"SENDER_DOMAIN_NXDOMAIN:HIGH"}; !slices.Equal(ids(got), want) {
			t.Errorf("findings = %v, want %v", ids(got), want)
		}
		if slices.Contains(rec.names, org) {
			t.Errorf("queried %v; the registered domain must not be asked", rec.names)
		}
	})
}

// MaxDNSLookups is what the worker multiplies by the timeout, so it has to be
// the real worst case: three lookups for each of three subdomains, plus the
// registered domain's MX for the From subdomain.
func TestMaxDNSLookupsIsTheWorstCase(t *testing.T) {
	rec := &recording{Resolver: &dnstest.Resolver{}} // nothing exists: every lookup runs
	// Distinct subdomains that all resolve to "not found", so every lookup
	// type runs. Only From gets the registered domain's MX.
	m := &email.Message{From: &email.Address{Domain: "x.a.test", RegisteredDomain: "a.test"}}
	m.AuthResults = []email.AuthResult{{DMARC: "pass", DMARCFrom: "x.a.test", Trusted: true}}
	for _, d := range []string{"b", "c", "d", "e"} {
		m.ReplyTo = append(m.ReplyTo, &email.Address{Domain: "x." + d + ".test", RegisteredDomain: d + ".test"})
	}
	runDNS(t, rec, time.Second, m)
	if len(rec.names) != MaxDNSLookups {
		t.Fatalf("%d lookups, MaxDNSLookups is %d", len(rec.names), MaxDNSLookups)
	}
}
