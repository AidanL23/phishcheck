package rules

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/AidanL23/phishcheck/internal/dnstest"
	"github.com/AidanL23/phishcheck/internal/email"
)

// addr builds an Address with only the fields rules read.
// registered is the eTLD+1; "" means unknown (unparseable or an IP literal).
func addr(name, address, registered string) *email.Address {
	return &email.Address{Name: name, Address: address, RegisteredDomain: registered}
}

// trustedAR is one trusted Authentication-Results header with the given DMARC result.
func trustedAR(dmarc string) []email.AuthResult {
	return []email.AuthResult{{AuthservID: "mx.example.com", DMARC: dmarc, Trusted: true}}
}

// TestRuleEdgeCases covers cases the sample emails don't: each row runs one
// rule against a hand-built Message, so a failure points at exactly one rule.
func TestRuleEdgeCases(t *testing.T) {
	// The brand rows below depend on brands.go; fail loudly if that changes
	// rather than letting them pass or fail for the wrong reason.
	if len(brandsInName("PayPal")) == 0 {
		t.Fatal(`these cases assume brands.go has a "paypal" phrase`)
	}

	from := addr("", "jane@example.com", "example.com")

	tests := []struct {
		name     string
		rule     Rule
		m        *email.Message
		want     int    // findings expected from this rule
		evidence string // if set, every finding's Evidence must contain it
	}{
		// --- AUTH_DMARC_FAIL: temperror/permerror say nothing about the sender.
		{"dmarc temperror trusted", authDMARCFail,
			&email.Message{AuthResults: trustedAR("temperror")}, 0, ""},
		{"dmarc permerror trusted", authDMARCFail,
			&email.Message{AuthResults: trustedAR("permerror")}, 0, ""},
		// Control: same header with "fail" does fire, so the rows above can't
		// pass just because the rule never fires on hand-built headers.
		{"dmarc fail trusted (control)", authDMARCFail,
			&email.Message{AuthResults: trustedAR("fail")}, 1, ""},
		// A pass for one From header doesn't hide a fail for the other in
		// the same header (review of PR #53).
		{"dmarc fail beside a pass in one header", authDMARCFail,
			&email.Message{AuthResults: []email.AuthResult{email.ParseAuthResults(
				"mx.example.com; dmarc=pass header.from=evil.net; dmarc=fail header.from=paypal.com", "mx.example.com")}}, 1, "paypal.com"},
		{"dmarc none beside a pass in one header", authDMARCFail,
			&email.Message{AuthResults: []email.AuthResult{email.ParseAuthResults(
				"mx.example.com; dmarc=pass header.from=evil.net; dmarc=none header.from=x.com", "mx.example.com")}}, 0, ""},

		// --- REPLY_TO_MISMATCH: every Reply-To is checked, in any order.
		{"reply-to: second of two mismatches", replyToMismatch{},
			&email.Message{From: from, ReplyTo: []*email.Address{
				addr("", "jane@example.com", "example.com"),
				addr("", "pay@evil.net", "evil.net"),
			}}, 1, "pay@evil.net"},
		{"reply-to: first of two mismatches", replyToMismatch{},
			&email.Message{From: from, ReplyTo: []*email.Address{
				addr("", "pay@evil.net", "evil.net"),
				addr("", "jane@example.com", "example.com"),
			}}, 1, "pay@evil.net"},
		{"reply-to: the same domain as xn--", replyToMismatch{},
			&email.Message{From: addr("", "a@b\u00fccher.de", "b\u00fccher.de"), ReplyTo: []*email.Address{
				addr("", "a@xn--bcher-kva.de", "xn--bcher-kva.de"),
			}}, 0, ""},
		{"name: own address as Unicode", displayNameEmbeddedAddress{},
			&email.Message{From: addr("info@b\u00fccher.de", "info@xn--bcher-kva.de", "xn--bcher-kva.de")}, 0, ""},
		{"name: own address as xn--", displayNameEmbeddedAddress{},
			&email.Message{From: addr("info@xn--bcher-kva.de", "info@b\u00fccher.de", "b\u00fccher.de")}, 0, ""},
		{"name: Cyrillic lookalike of the sender", displayNameEmbeddedAddress{},
			&email.Message{From: addr("info@p\u0430ypal.com", "info@paypal.com", "paypal.com")}, 1, ""},
		// Unknown is not evidence of a mismatch.
		{"reply-to: empty RegisteredDomain", replyToMismatch{},
			&email.Message{From: from, ReplyTo: []*email.Address{
				addr("", "x@[192.0.2.1]", ""),
			}}, 0, ""},

		// --- Display-name tricks: visible() must fold them before matching.
		{"brand: fullwidth name", displayNameBrandMismatch{},
			&email.Message{From: addr("ＰａｙＰａｌ", "alerts@evil.net", "evil.net")}, 1, "brand: "},
		// fromEvidence uses %q, so the analyst sees the hidden character.
		{"brand: zero-width space", displayNameBrandMismatch{},
			&email.Message{From: addr("Pay\u200bPal", "alerts@evil.net", "evil.net")}, 1, `\u200b`},
		{"embedded: fullwidth @", displayNameEmbeddedAddress{},
			&email.Message{From: addr("john＠paypal.com", "alerts@evil.net", "evil.net")}, 1, ""},
		// Control: an ordinary name fires nothing.
		{"brand: plain name (control)", displayNameBrandMismatch{},
			&email.Message{From: addr("Jane Doe", "alerts@evil.net", "evil.net")}, 0, ""},

		// --- IP-literal From has no RegisteredDomain, so it can't be the brand's.
		{"brand: IP-literal From", displayNameBrandMismatch{},
			&email.Message{From: addr("PayPal", "alerts@[192.0.2.1]", "")}, 1, "brand: "},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := tt.rule.Check(context.Background(), tt.m)
			if len(got) != tt.want {
				t.Fatalf("got %d findings, want %d: %+v", len(got), tt.want, got)
			}
			for _, f := range got {
				if f.RuleID != tt.rule.ID() {
					t.Errorf("RuleID = %q, want %q", f.RuleID, tt.rule.ID())
				}
				if tt.evidence != "" && !strings.Contains(f.Evidence, tt.evidence) {
					t.Errorf("Evidence %q does not contain %q", f.Evidence, tt.evidence)
				}
			}
		})
	}
}

// #45: Reply-To lists are cut at 50 addresses, but an address on another
// domain after the cut is still kept, so the rule still fires on it.
func TestReplyToMismatchAfterLongList(t *testing.T) {
	list := strings.Repeat("jane@example.com, ", 5000) + "pay@evil.net"
	m, err := email.Parse([]byte("From: jane@example.com\r\nReply-To: "+list+"\r\n\r\nbody\r\n"), email.Options{})
	if err != nil {
		t.Fatal(err)
	}
	fs := replyToMismatch{}.Check(context.Background(), m)
	if len(fs) != 1 || !strings.Contains(fs[0].Evidence, "pay@evil.net") {
		t.Errorf("findings %+v, want one for pay@evil.net", fs)
	}
}

// Parsing keeps only part of a long Reply-To list (#45). Whatever pads the
// list, every rule must score the same as on the whole list, and the DNS
// rules must look up the same domains. The whole list is parsed here in
// chunks short enough to keep in full. This fails if ruleCapFactor or
// maxDNSDomains changes without the copies in internal/email.
func TestReplyToPaddingKeepsScore(t *testing.T) {
	numbered := func(format string, n int) []string {
		var out []string
		for i := range n {
			out = append(out, fmt.Sprintf(format, i))
		}
		return out
	}
	fill := slices.Repeat([]string{"ceo@example.com"}, 50)
	long := strings.Repeat("a", 300)
	tests := map[string][]string{
		"subdomains of From's domain": slices.Concat(fill, numbered("a@s%d.example.com", 50), []string{"pay@evil.net"}),
		"no-TLD domains":              slices.Concat(fill, numbered("x@host%d", 50), []string{"pay@evil.net"}),
		"IP literals":                 slices.Concat(fill, numbered("c@[192.0.2.%d]", 50), []string{"x@host1", "x@host2"}),
		"a bare public suffix":        slices.Concat(fill, slices.Repeat([]string{"a@co.uk"}, 50), numbered("a@nx%d.evil.net", 5)),
		"other domains":               slices.Concat(fill, numbered("x@d%d.example", 60), []string{"x@host1", "x@host2"}),
		// Each repeat gives the same finding, which analyze drops.
		"repeats": slices.Concat(fill, slices.Repeat([]string{"b@intranet", "pay@evil.net"}, 50), []string{"a@localhost", "pay2@evil.net"}),
		// Quoted, each is cut at 254 bytes, so both read the same. The
		// DNS rules already have their domains, so only REPLY_TO_MISMATCH
		// can keep pay@evil.net.
		"long addresses that quote the same": slices.Concat(fill[3:], []string{"x@a.example.com", "x@b.example.com", "x@c.example.com"},
			[]string{long + "b@evil.net", long + "c@evil.net", "pay@evil.net", "ceo@example.com"}),
	}
	// Duplicates removed as analyze does; this package can't import it.
	run := func(m *email.Message) (int32, []string) {
		var fs []Finding
		seen := map[[2]string]bool{}
		var dns []string
		for _, r := range append(All(), DNS(&dnstest.Resolver{}, time.Second)...) {
			for _, f := range r.Check(context.Background(), m) {
				if seen[[2]string{f.RuleID, f.Evidence}] {
					continue
				}
				seen[[2]string{f.RuleID, f.Evidence}] = true
				fs = append(fs, f)
				if strings.HasPrefix(f.RuleID, "DNS_") || strings.HasPrefix(f.RuleID, "SENDER_DOMAIN_N") && f.RuleID != "SENDER_DOMAIN_NO_TLD" {
					dns = append(dns, f.RuleID+" "+f.Evidence)
				}
			}
		}
		return Score(fs).Total, dns
	}
	parse := func(list []string) *email.Message {
		m, err := email.Parse([]byte("From: ceo@example.com\r\nReply-To: "+strings.Join(list, ", ")+"\r\n\r\nbody\r\n"), email.Options{})
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	for name, list := range tests {
		t.Run(name, func(t *testing.T) {
			whole := parse(list[:50])
			for chunk := range slices.Chunk(list[50:], 50) {
				whole.ReplyTo = append(whole.ReplyTo, parse(chunk).ReplyTo...)
			}
			cut := parse(list)
			if len(cut.ReplyTo) == len(whole.ReplyTo) {
				t.Fatalf("nothing was dropped from %d addresses", len(whole.ReplyTo))
			}
			wantScore, wantDNS := run(whole)
			gotScore, gotDNS := run(cut)
			if gotScore != wantScore {
				t.Errorf("score %d, want %d as on the whole list", gotScore, wantScore)
			}
			if !slices.Equal(gotDNS, wantDNS) {
				t.Errorf("DNS findings\n%q\nwant\n%q", gotDNS, wantDNS)
			}
		})
	}
}
