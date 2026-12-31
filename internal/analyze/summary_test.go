package analyze_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"google.golang.org/protobuf/proto"

	pb "github.com/AidanL23/phishcheck/gen/go/phishcheck/v1"
)

func TestSummary(t *testing.T) {
	const from = "From: =?utf-8?Q?Caf=C3=A9?= <a@example.org>\nTo: b@example.com\nSubject: =?utf-8?Q?=C3=9Cber?=\nDate: Tue, 1 Dec 2026 09:00:00 +0000\n"
	const pass = "dmarc=pass header.from=example.org"
	for _, tt := range []struct {
		name, headers string
		want          *pb.AuthSummary
	}{
		{"none", "", nil},
		{"trusted", "Authentication-Results: mx.example.com; spf=pass smtp.mailfrom=example.org; dkim=none; " + pass + "\n",
			&pb.AuthSummary{Server: "mx.example.com", Spf: "pass", Dkim: "none", Dmarc: "pass", Trusted: true, DmarcProvesSender: true}},
		{"untrusted", "Authentication-Results: mx.evil.example; spf=pass; " + pass + "\n",
			&pb.AuthSummary{Server: "mx.evil.example", Spf: "pass", Dmarc: "pass"}},
		{"trusted below an untrusted one", "Authentication-Results: mx.evil.example; dmarc=fail\nAuthentication-Results: mx.example.com; spf=softfail\n",
			&pb.AuthSummary{Server: "mx.example.com", Spf: "softfail", Trusted: true}},
		{"no server name", "Authentication-Results: spf=fail (sender IP is 192.0.2.1) smtp.mailfrom=x.org; dkim=none; dmarc=none\n",
			&pb.AuthSummary{Spf: "fail", Dkim: "none", Dmarc: "none"}},
		// As in the rules: a lower failure counts, a lower pass doesn't.
		{"failures in a lower trusted header", "Authentication-Results: mx.example.com; spf=pass; dkim=pass; " + pass +
			"\nAuthentication-Results: mx.example.com; spf=fail; dkim=fail; dmarc=fail\n",
			&pb.AuthSummary{Server: "mx.example.com", Spf: "fail", Dkim: "fail", Dmarc: "fail", Trusted: true}},
		{"a softfail below a fail", "Authentication-Results: mx.example.com; spf=fail\nAuthentication-Results: mx.example.com; spf=softfail\n",
			&pb.AuthSummary{Server: "mx.example.com", Spf: "fail", Trusted: true}},
		{"a pass in a lower trusted header", "Authentication-Results: mx.example.com; spf=none\nAuthentication-Results: mx.example.com; " + pass + "\n",
			&pb.AuthSummary{Server: "mx.example.com", Spf: "none", Trusted: true}},
		{"pass and fail in one header", "Authentication-Results: mx.example.com; " + pass + "; dmarc=fail header.from=evil.net\n",
			&pb.AuthSummary{Server: "mx.example.com", Dmarc: "fail", Trusted: true}},
		{"a pass for another domain", "Authentication-Results: mx.example.com; dmarc=pass header.from=evil.net\n",
			&pb.AuthSummary{Server: "mx.example.com", Dmarc: "pass", Trusted: true}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if tt.want != nil {
				tt.want.TrustedServer = trusted // the setting, whatever the email says
			}
			got := run(t, tt.headers+from+"\nhi\n").GetEmail()
			want := &pb.EmailSummary{FromName: "Caf\u00e9", FromAddress: "a@example.org", Subject: "\u00dcber",
				Date: "Tue, 1 Dec 2026 09:00:00 +0000", Auth: tt.want}
			if !proto.Equal(got, want) {
				t.Errorf("\n got %v\nwant %v", got, want)
			}
		})
	}
}

// The summary is of the email the score is from, and a pass in an attached
// one proves nothing.
func TestSummaryOfForwardedEmail(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(samplesDir, "lookalike.eml"))
	if err != nil {
		t.Fatal(err)
	}
	e := run(t, forward(colleague, string(raw))).GetEmail()
	if !e.GetAttached() || e.GetFromAddress() != "alerts@payment-alerts.example.org" ||
		e.GetAuth().GetDmarc() != "pass" || !e.GetAuth().GetTrusted() || e.GetAuth().GetDmarcProvesSender() || !e.GetAuth().GetPassUnproven() {
		t.Errorf("attached email's summary: %v", e)
	}
	e = run(t, forward("From: Bonus <bonus@win4892.onmicrosoft.com>\nTo: soc@example.com\nSubject: x\n", noAuthResults)).GetEmail()
	if e.GetAttached() || e.GetFromAddress() != "bonus@win4892.onmicrosoft.com" {
		t.Errorf("outer email's summary: %v", e)
	}
}

// Header fields can be megabytes and any bytes: the summary stays small and
// valid UTF-8, or the whole report fails to marshal.
func TestSummaryOfHugeFields(t *testing.T) {
	huge := strings.Repeat("\xff\u00e9", 100_000)
	r := run(t, "From: "+huge+" <"+huge+"@example.org>\nSubject: "+huge+"\nDate: "+huge+
		"\nAuthentication-Results: "+huge+"; spf="+huge+"; dkim="+huge+"; dmarc="+huge+"\n\nhi\n")
	b, err := proto.Marshal(r.GetEmail())
	if err != nil || len(b) > 3000 || !utf8.Valid([]byte(r.GetEmail().GetDate())) {
		t.Errorf("%d bytes, %v", len(b), err)
	}
}
