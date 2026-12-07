package analyze_test

import (
	"testing"

	pb "github.com/AidanL23/phishcheck/gen/go/phishcheck/v1"
	"github.com/AidanL23/phishcheck/internal/rules"
)

// day3Sample is the example email from §3.7 of the build guide. Headers must
// start at column 0.
const day3Sample = `From: "PayPal Support" <alerts@secure-paypal-login.net>
Reply-To: billing@mail-recovery.net
To: user@example.com
Subject: Urgent: verify your account
Date: Mon, 20 Oct 2026 09:00:00 -0400
Message-ID: <a1b2c3@secure-paypal-login.net>
Authentication-Results: mx.example.com; spf=fail smtp.mailfrom=secure-paypal-login.net; dkim=none; dmarc=fail header.from=secure-paypal-login.net
MIME-Version: 1.0
Content-Type: text/plain; charset=utf-8

Your account is suspended. Visit http://185.220.101.4/login to restore access.
`

// TestDay3SampleScore pins the end-to-end score with offline rules only. The
// DNS rules would add to it, and depend on what the resolver answers.
func TestDay3SampleScore(t *testing.T) {
	tests := []struct {
		name    string
		trusted string
		total   int32
		verdict pb.Verdict
	}{
		// Brand 10 + Reply-To 10 + IP URL 20 + DMARC 25 + SPF 10.
		{"trusted", trusted, 75, pb.Verdict_VERDICT_LIKELY_PHISHING},
		// The auth failures are not believed, so only the first three count.
		{"untrusted", "", 40, pb.Verdict_VERDICT_SUSPICIOUS},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fs := analyzeRaw(t, []byte(day3Sample), tt.trusted)
			got := rules.Score(fs)
			if got.Total != tt.total || got.Verdict != tt.verdict {
				t.Errorf("got %d %v; want %d %v\nfindings:\n%s",
					got.Total, got.Verdict, tt.total, tt.verdict, dump(fs))
			}
		})
	}
}
