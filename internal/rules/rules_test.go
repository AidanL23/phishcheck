package rules

import (
	"context"
	"strings"
	"testing"

	"github.com/AidanL23/phishcheck/internal/email"
)

// addr builds an Address with only the fields rules read.
// registered is the eTLD+1; "" means unknown (unparseable or an IP literal).
func addr(name, address, registered string) *email.Address {
	return &email.Address{Name: name, StdName: name, Address: address, RegisteredDomain: registered}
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
