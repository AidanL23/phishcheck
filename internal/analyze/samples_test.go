package analyze_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/AidanL23/phishcheck/internal/analyze"
	"github.com/AidanL23/phishcheck/internal/email"
	"github.com/AidanL23/phishcheck/internal/rules"
)

var samplesDir = filepath.Join("..", "..", "samples", "synthetic")

// trusted is the authserv-id on every synthetic sample's genuine A-R header.
const trusted = "mx.example.com"

// noAuthResults has no Authentication-Results header at all, the only case where
// AUTH_RESULTS_MISSING should fire. No sample file covers it, so it lives inline.
// Headers must start at column 0: a raw string keeps any indentation you add.
const noAuthResults = `From: "Dana Whitfield" <dana.whitfield@northwind-supply.com>
To: user@example.com
Subject: Lunch Thursday?
Date: Mon, 30 Nov 2026 12:00:00 -0500
Message-ID: <lunch.20261130@northwind-supply.com>
MIME-Version: 1.0
Content-Type: text/plain; charset=utf-8

Still on for Thursday?
`

// badFrom has a From address that net/mail cannot parse (double @). Parse should
// recover it, keep a non-nil From and record a parse error, not fail the email.
const badFrom = `From: Dana Whitfield <dana@@northwind-supply.com>
To: user@example.com
Subject: Lunch Thursday?
Date: Mon, 30 Nov 2026 12:00:00 -0500
Message-ID: <lunch2.20261130@northwind-supply.com>
MIME-Version: 1.0
Content-Type: text/plain; charset=utf-8

Still on for Thursday?
`

// htmlMail is the header block for the inline HTML cases below.
const htmlMail = `From: "Newsletter" <news@news.example.org>
To: user@example.com
Subject: This week
MIME-Version: 1.0
Content-Type: text/html; charset=utf-8

`

// disguisedExe is an executable's first bytes (MZ) under a .pdf name. No sample
// file covers ATTACHMENT_CONTENT_MISMATCH, so it lives inline.
const disguisedExe = `From: "Vendor Invoices" <billing@vendor-invoices.example.org>
To: user@example.com
Subject: Invoice 40818
MIME-Version: 1.0
Content-Type: application/pdf; name="invoice.pdf"
Content-Disposition: attachment; filename="invoice.pdf"
Content-Transfer-Encoding: base64

TVqQAAMAAAAEAAAA
`

func TestRulesOnSamples(t *testing.T) {
	tests := []struct {
		name    string
		file    string   // a file in samples/synthetic/; "" means use raw
		raw     string   // inline email for cases no sample file covers
		trusted string   // TrustedAuthserv passed to Parse
		want    []string // every RuleID expected, duplicates included; nil means no findings
	}{
		// mx.example.com trusted: the genuine A-R header is believed.
		{"clean/trusted", "clean.eml", "", trusted, nil},
		{"replyto/trusted", "replyto-mismatch.eml", "", trusted, []string{"REPLY_TO_MISMATCH"}},
		{"display/trusted", "display-name-spoof.eml", "", trusted,
			[]string{"DISPLAY_NAME_EMBEDDED_ADDRESS", "DISPLAY_NAME_BRAND_MISMATCH"}},
		{"authfail/trusted", "auth-fail.eml", "", trusted,
			[]string{"AUTH_DMARC_FAIL", "AUTH_SPF_FAIL", "AUTH_DKIM_FAIL"}},
		// Both forged headers are untrusted, with distinct evidence, so dedupe keeps two.
		// The empty-authserv-id header is also malformed: no real MTA writes one, so the
		// parser records it and PARSE_ERROR fires as well. That is a forgery signal, not noise.
		{"forged/trusted", "auth-forged.eml", "", trusted,
			[]string{"AUTH_RESULTS_UNTRUSTED", "AUTH_RESULTS_UNTRUSTED", "PARSE_ERROR"}},

		// Nothing trusted (the env var unset): no A-R header may be believed, so the
		// fail rules go quiet and every A-R header is reported as untrusted instead.
		{"clean/untrusted", "clean.eml", "", "", []string{"AUTH_RESULTS_UNTRUSTED"}},
		{"replyto/untrusted", "replyto-mismatch.eml", "", "",
			[]string{"REPLY_TO_MISMATCH", "AUTH_RESULTS_UNTRUSTED"}},
		{"display/untrusted", "display-name-spoof.eml", "", "",
			[]string{"DISPLAY_NAME_EMBEDDED_ADDRESS", "DISPLAY_NAME_BRAND_MISMATCH", "AUTH_RESULTS_UNTRUSTED"}},
		{"authfail/untrusted", "auth-fail.eml", "", "", []string{"AUTH_RESULTS_UNTRUSTED"}},
		// The empty-authserv-id header must stay untrusted when the setting is also empty (the 3.4 guard).
		{"forged/untrusted", "auth-forged.eml", "", "",
			[]string{"AUTH_RESULTS_UNTRUSTED", "AUTH_RESULTS_UNTRUSTED", "PARSE_ERROR"}},

		// Link and attachment samples (4.5). Their A-R header passes under the trusted
		// ID, so every finding here comes from the body or the attachment.
		{"link-mismatch", "link-mismatch.eml", "", trusted, []string{"LINK_TEXT_MISMATCH"}},
		{"ip-url", "ip-url.eml", "", trusted, []string{"SENDER_DOMAIN_UNRELATED", "URL_IP_HOST"}},
		{"punycode", "punycode.eml", "", trusted, []string{"SENDER_DOMAIN_UNRELATED", "URL_PUNYCODE", "URL_LOOKALIKE_DOMAIN"}},
		{"lookalike", "lookalike.eml", "", trusted, []string{"SENDER_DOMAIN_UNRELATED", "URL_LOOKALIKE_DOMAIN"}},
		{"double-ext", "attachment-double-ext.eml", "", trusted,
			[]string{"ATTACHMENT_RISKY_TYPE", "ATTACHMENT_DOUBLE_EXTENSION"}},
		{"html-attachment", "attachment-html.eml", "", trusted, []string{"ATTACHMENT_RISKY_TYPE"}},
		{"macro-attachment", "attachment-macro.eml", "", trusted, []string{"ATTACHMENT_RISKY_TYPE"}},

		// Only the outer email: Run, not Findings, goes on to the attached one (#75).
		{"forwarded", "forwarded-lookalike.eml", "", trusted, nil},

		// Rules none of the seven samples trigger.
		{"credentials-in-url", "", htmlMail + `<a href="http://user@example.net/">Read more</a>`, trusted,
			[]string{"URL_CREDENTIALS_IN_URL", "AUTH_RESULTS_MISSING"}},
		{"brand-in-unrelated", "", htmlMail + `<a href="https://paypal.com.verify-login.example.net/">Read more</a>`, trusted,
			[]string{"URL_BRAND_IN_UNRELATED_DOMAIN", "AUTH_RESULTS_MISSING"}},
		{"shortener", "", htmlMail + `<a href="https://bit.ly/abc123">Read more</a>`, trusted,
			[]string{"SENDER_DOMAIN_UNRELATED", "AUTH_RESULTS_MISSING", "URL_SHORTENER"}},
		{"content-mismatch", "", disguisedExe, trusted,
			[]string{"ATTACHMENT_CONTENT_MISMATCH", "AUTH_RESULTS_MISSING"}},

		// Negative case: ordinary links must stay quiet. Same-site text and href,
		// and a file name in link text that must not be read as a domain.
		{"benign-links", "", htmlMail + `<a href="https://click.paypal.com/x">www.paypal.com</a>
<a href="https://news.example.org/a.pdf">invoice.pdf</a>`, trusted,
			[]string{"AUTH_RESULTS_MISSING"}},

		// A Microsoft 365 default tenant domain in From (#17).
		{"tenant", "", strings.Replace(noAuthResults, "dana.whitfield@northwind-supply.com", "bonus@win4892.onmicrosoft.com", 1), trusted,
			[]string{"SENDER_DEFAULT_TENANT_DOMAIN", "AUTH_RESULTS_MISSING"}},

		// A Return-Path on another registered domain than From (#18).
		{"return-path", "", "Return-Path: <bounce@mailer.example.net>\n" + noAuthResults, trusted,
			[]string{"RETURN_PATH_MISMATCH", "AUTH_RESULTS_MISSING"}},

		// Inline cases for a missing A-R header and an unparseable From.
		{"missing", "", noAuthResults, trusted, []string{"AUTH_RESULTS_MISSING"}},
		{"badfrom", "", badFrom, trusted, []string{"PARSE_ERROR", "AUTH_RESULTS_MISSING"}},
	}

	// Every sample file must have at least one row, so a new sample can't sit untested.
	covered := map[string]bool{}
	for _, tc := range tests {
		if tc.file != "" {
			covered[tc.file] = true
		}
	}
	files, err := filepath.Glob(filepath.Join(samplesDir, "*.eml"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no samples in %s (err=%v)", samplesDir, err)
	}
	for _, f := range files {
		if !covered[filepath.Base(f)] {
			t.Errorf("%s has no row in this table", filepath.Base(f))
		}
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			raw := []byte(tc.raw)
			if tc.file != "" {
				var err error
				if raw, err = os.ReadFile(filepath.Join(samplesDir, tc.file)); err != nil {
					t.Fatalf("read sample: %v", err) // also catches a typo in the file name
				}
			}

			fs := analyzeRaw(t, raw, tc.trusted)

			// Compare the full sorted list, not "contains", so every row is also a
			// negative test: a rule that fires where it shouldn't fails the row.
			want := slices.Clone(tc.want)
			slices.Sort(want)
			if got := ruleIDs(fs); !slices.Equal(got, want) {
				t.Errorf("rule IDs\n got: %v\nwant: %v\nfindings:\n%s", got, want, dump(fs))
			}

			// Checks every finding must pass, whatever rule produced it.
			for _, f := range fs {
				if f.Severity == 0 { // the proto zero value is UNSPECIFIED, a rule bug per rule.go
					t.Errorf("%s: Severity is UNSPECIFIED", f.RuleID)
				}
				if f.Evidence == "" && f.RuleID != "AUTH_RESULTS_MISSING" { // MISSING has nothing to quote
					t.Errorf("%s: empty Evidence", f.RuleID)
				}
			}
		})
	}
}

// TestSampleEvidence pins severity and evidence for the §4.5 samples, end to end
// from the bytes. TestRulesOnSamples above checks which rules fire.
func TestSampleEvidence(t *testing.T) {
	const high, medium = "SEVERITY_HIGH", "SEVERITY_MEDIUM"
	unrelated := func(from string) string {
		return `SENDER_DOMAIN_UNRELATED SEVERITY_LOW "example.org" is not mentioned; From: ` + from
	}
	const cyrillic = "xn--pypal-4ve.com (decodes to p\u0430ypal.com, spelled \"p\\u0430ypal.com\")"
	want := map[string][]string{
		"link-mismatch.eml": {"LINK_TEXT_MISMATCH " + high + ` goes to account-check.example.net; text="https://www.paypal.com/" href=http://account-check.example.net/x`},
		"ip-url.eml":        {unrelated(`"Help Desk" <helpdesk@helpdesk.example.org>`), "URL_IP_HOST " + high + " http://203.0.113.50/login"},
		"punycode.eml": {
			unrelated(`"Account Security" <security@secure-notices.example.org>`),
			"URL_PUNYCODE " + medium + " " + cyrillic,
			"URL_LOOKALIKE_DOMAIN " + high + " " + cyrillic + " ~ paypal.com",
		},
		"lookalike.eml": {unrelated(`"Payment Alerts" <alerts@payment-alerts.example.org>`), "URL_LOOKALIKE_DOMAIN " + high + " paypa1.com ~ paypal.com"},
		"attachment-double-ext.eml": {
			"ATTACHMENT_RISKY_TYPE " + high + ` "invoice.pdf.exe" (application/octet-stream)`,
			"ATTACHMENT_DOUBLE_EXTENSION " + high + ` "invoice.pdf.exe" (application/octet-stream)`,
		},
		"attachment-html.eml":  {"ATTACHMENT_RISKY_TYPE " + medium + ` "shared-document.html" (text/html)`},
		"attachment-macro.eml": {"ATTACHMENT_RISKY_TYPE " + high + ` "benefits-form.docm" (application/vnd.ms-word.document.macroenabled.12)`},
	}
	for file, lines := range want {
		t.Run(file, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join(samplesDir, file))
			if err != nil {
				t.Fatalf("read sample: %v", err)
			}
			var got []string
			for _, f := range analyzeRaw(t, raw, trusted) {
				got = append(got, fmt.Sprintf("%s %s %s", f.RuleID, f.Severity, f.Evidence))
			}
			if !slices.Equal(got, lines) {
				t.Errorf("got  %q\nwant %q", got, lines)
			}
		})
	}
}

// analyzeRaw runs the same pipeline the worker will: bytes -> Parse -> every registered rule.
func analyzeRaw(t *testing.T, raw []byte, trustedAuthserv string) []rules.Finding {
	t.Helper()
	m, err := email.Parse(raw, email.Options{TrustedAuthserv: trustedAuthserv})
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	fs, err := analyze.Findings(context.Background(), m, rules.All())
	if err != nil {
		t.Fatalf("Findings: %v", err)
	}
	return fs
}

// ruleIDs returns the sorted RuleIDs, duplicates kept, so counts matter.
func ruleIDs(fs []rules.Finding) []string {
	ids := make([]string, 0, len(fs))
	for _, f := range fs {
		ids = append(ids, f.RuleID)
	}
	slices.Sort(ids)
	return ids
}

// dump prints each finding for a failure message. %q escapes the evidence, because
// evidence is attacker-controlled text and could hold control characters.
func dump(fs []rules.Finding) string {
	var b strings.Builder
	for _, f := range fs {
		fmt.Fprintf(&b, "  %s: %q\n", f.RuleID, f.Evidence)
	}
	return b.String()
}
