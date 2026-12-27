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
		// Brand 10 + Reply-To 10 + IP URL 20 + DMARC 25 + SPF 10 + wording 5.
		{"trusted", trusted, 80, pb.Verdict_VERDICT_LIKELY_PHISHING},
		// The auth failures are not believed, so only the first three and the wording count.
		{"untrusted", "", 45, pb.Verdict_VERDICT_SUSPICIOUS},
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

// Honest mail that the signals of #71 come closest to. Each must stay CLEAN.
const clubInBcc = `From: "Rolling Bay Cycling Club" <rollingbaycc@gmail.com>
To: undisclosed-recipients:;
Subject: March newsletter
Date: Sun, 1 Mar 2026 09:00:00 +0000
Message-ID: <march@mail.gmail.com>
Authentication-Results: mx.example.com; spf=pass smtp.mailfrom=gmail.com; dkim=pass header.d=gmail.com; dmarc=pass header.from=gmail.com
MIME-Version: 1.0
Content-Type: text/html; charset=utf-8

<p>Hi all, the spring ride is on 14 March. Please <a href="https://www.eventbrite.com/e/spring-ride">sign up</a> within 48 hours.</p>
<p>Thank you to everyone for the donation to our charity ride, which raised $1,250.</p>
`

const plumberOnGmail = `From: "Smith Plumbing Invoices" <smithplumbing.leeds@gmail.com>
To: user@example.com
Subject: Invoice 1204
Date: Mon, 2 Mar 2026 09:00:00 +0000
Message-ID: <inv1204@mail.gmail.com>
Authentication-Results: mx.example.com; spf=pass smtp.mailfrom=gmail.com; dkim=pass header.d=gmail.com; dmarc=pass header.from=gmail.com
MIME-Version: 1.0
Content-Type: text/plain; charset=utf-8

Please find the invoice for the boiler repair. Payment is due within 14 days.
Call me on 0113 496 0000 with any questions. Thanks, Joe Smith
`

func TestHonestSmallSenders(t *testing.T) {
	for name, tt := range map[string]struct {
		raw   string
		total int32
	}{
		"a club's newsletter in Bcc": {clubInBcc, 10}, // RECIPIENT_NOT_SHOWN
		"a small business on Gmail":  {plumberOnGmail, 0},
	} {
		t.Run(name, func(t *testing.T) {
			fs := analyzeRaw(t, []byte(tt.raw), trusted)
			got := rules.Score(fs)
			if got.Total != tt.total || got.Verdict != pb.Verdict_VERDICT_CLEAN {
				t.Errorf("got %d %v; want %d CLEAN\nfindings:\n%s", got.Total, got.Verdict, tt.total, dump(fs))
			}
		})
	}
}
