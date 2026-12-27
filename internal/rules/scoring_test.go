package rules_test

import (
	"slices"
	"testing"

	pb "github.com/AidanL23/phishcheck/gen/go/phishcheck/v1"
	"github.com/AidanL23/phishcheck/internal/rules"
)

func TestScore(t *testing.T) {
	f := func(id string, sev pb.Severity) rules.Finding { return rules.Finding{RuleID: id, Severity: sev} }
	const info, low, medium, high = pb.Severity_SEVERITY_INFO, pb.Severity_SEVERITY_LOW,
		pb.Severity_SEVERITY_MEDIUM, pb.Severity_SEVERITY_HIGH
	const clean, suspicious, phishing = pb.Verdict_VERDICT_CLEAN,
		pb.Verdict_VERDICT_SUSPICIOUS, pb.Verdict_VERDICT_LIKELY_PHISHING

	tests := []struct {
		name    string
		in      []rules.Finding
		points  []int32
		total   int32
		verdict pb.Verdict
	}{
		{"nothing", nil, []int32{}, 0, clean},
		{"info never scores", []rules.Finding{f("FINDINGS_TRUNCATED", info), f("DNS_LOOKUP_FAILED", info)},
			[]int32{0, 0}, 0, clean},
		{"cap", []rules.Finding{f("URL_SHORTENER", low), f("URL_SHORTENER", low), f("URL_SHORTENER", low)},
			[]int32{5, 5, 0}, 10, clean},
		{"mixed severities", []rules.Finding{f("ATTACHMENT_RISKY_TYPE", medium),
			f("ATTACHMENT_RISKY_TYPE", high), f("ATTACHMENT_RISKY_TYPE", high)},
			[]int32{0, 20, 20}, 40, suspicious},
		{"20 is suspicious", []rules.Finding{f("URL_IP_HOST", high)}, []int32{20}, 20, suspicious},
		{"50 is phishing", []rules.Finding{f("LINK_TEXT_MISMATCH", high), f("AUTH_DMARC_FAIL", high)},
			[]int32{25, 25}, 50, phishing},
		{"MEDIUM override", []rules.Finding{f("AUTH_SENDER_UNVERIFIED", medium)}, []int32{15}, 15, clean},
		{"no MEDIUM override for its LOW", []rules.Finding{f("AUTH_SENDER_UNVERIFIED", low)}, []int32{5}, 5, clean},
		// A sender nothing backs up and the reason why are one problem (#69).
		{"one problem counts once", []rules.Finding{f("AUTH_SENDER_UNVERIFIED", medium), f("SENDER_DOMAIN_NO_SPF", medium)},
			[]int32{5, 10}, 15, clean},
		{"a brand's name on an unrelated domain", []rules.Finding{f("SENDER_DOMAIN_UNRELATED", high), f("DISPLAY_NAME_BRAND_MISMATCH", medium)},
			[]int32{10, 10}, 20, suspicious},
		{"a Reply-To's problem is another one", []rules.Finding{f("AUTH_SENDER_UNVERIFIED", medium),
			{RuleID: "SENDER_DOMAIN_NO_SPF", Severity: medium, ReplyTo: true}}, []int32{15, 10}, 25, suspicious},
		{"never less than without it", []rules.Finding{f("AUTH_SPF_FAIL", medium), f("AUTH_SENDER_UNVERIFIED", medium), f("AUTH_DKIM_FAIL", medium)},
			[]int32{10, 0, 10}, 20, suspicious},
		{"a small club: no SPF record and no recipient shown", []rules.Finding{f("RECIPIENT_NOT_SHOWN", medium), f("AUTH_SENDER_UNVERIFIED", medium), f("SENDER_DOMAIN_NO_SPF", medium)},
			[]int32{0, 5, 10}, 15, clean},
		{"a small club: SPF failed and no recipient shown", []rules.Finding{f("RECIPIENT_NOT_SHOWN", medium), f("AUTH_SENDER_UNVERIFIED", medium), f("AUTH_SPF_FAIL", medium)},
			[]int32{0, 5, 10}, 15, clean},
		{"the same, the other way round", []rules.Finding{f("AUTH_SPF_FAIL", medium), f("AUTH_SENDER_UNVERIFIED", medium), f("RECIPIENT_NOT_SHOWN", medium)},
			[]int32{10, 5, 0}, 15, clean},
		// Only what the unverified finding has left counts, or one more bad
		// finding would lower the score.
		{"no recipient shown beside a cut finding", []rules.Finding{f("RECIPIENT_NOT_SHOWN", medium), f("AUTH_SENDER_UNVERIFIED", low), f("REPLY_TO_MISMATCH", medium)},
			[]int32{5, 5, 10}, 20, suspicious},
		{"another problem adds up", []rules.Finding{f("AUTH_SENDER_UNVERIFIED", medium), f("REPLY_TO_MISMATCH", medium)},
			[]int32{15, 10}, 25, suspicious},
		// An override is for a rule's HIGH findings: a LOW one is worth 5 (#52).
		{"override only for HIGH", []rules.Finding{f("LINK_TEXT_MISMATCH", low), f("LINK_TEXT_MISMATCH", low),
			f("LINK_TEXT_MISMATCH", low)}, []int32{5, 5, 0}, 10, clean},
		{"HIGH and LOW of one rule", []rules.Finding{f("LINK_TEXT_MISMATCH", low), f("LINK_TEXT_MISMATCH", high)},
			[]int32{5, 25}, 30, suspicious},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := rules.Score(tt.in)
			if !slices.Equal(got.Points, tt.points) || got.Total != tt.total || got.Verdict != tt.verdict {
				t.Errorf("got %+v; want points %v, total %d, verdict %v", got, tt.points, tt.total, tt.verdict)
			}
		})
	}
}
