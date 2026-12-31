package analyze_test

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	pb "github.com/AidanL23/phishcheck/gen/go/phishcheck/v1"
	"github.com/AidanL23/phishcheck/internal/analyze"
	"github.com/AidanL23/phishcheck/internal/dnstest"
)

// forward attaches mail to a colleague's harmless email.
func forward(headers, mail string) string {
	return headers + "MIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=b\n\n" +
		"--b\nContent-Type: text/plain\n\nPlease check this.\n" +
		"--b\nContent-Type: message/rfc822\n\n" + mail + "\n--b--\n"
}

const colleague = "From: Sam Rivera <sam.rivera@example.com>\nTo: soc@example.com\nSubject: Fwd\n"

func run(t *testing.T, raw string) *pb.Report {
	t.Helper()
	r, err := analyze.Run(context.Background(), []byte(raw), analyze.Deps{
		TrustedAuthserv: trusted,
		Resolver:        healthyDNS("example.com", "example.org", "payment-alerts.example.org", "win4892.onmicrosoft.com", "northwind-supply.com"),
		DNSTimeout:      time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// scored lists the findings with points; the notes differ by design.
func scored(r *pb.Report) []string {
	var out []string
	for _, f := range r.GetFindings() {
		if f.GetPoints() > 0 {
			out = append(out, f.GetRuleId()+" "+f.GetEvidence())
		}
	}
	return out
}

func note(r *pb.Report, id string) string {
	for _, f := range r.GetFindings() {
		if f.GetRuleId() == id && f.GetSeverity() == pb.Severity_SEVERITY_INFO && f.GetPoints() == 0 {
			return f.GetEvidence()
		}
	}
	return ""
}

// A forwarded sample scores what it scores on its own (#75).
func TestForwardedSampleGetsItsOwnFindings(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(samplesDir, "lookalike.eml"))
	if err != nil {
		t.Fatal(err)
	}
	alone, fwd := run(t, string(raw)), run(t, forward(colleague, string(raw)))
	if alone.GetScore() == 0 || fwd.GetScore() != alone.GetScore() || !slices.Equal(scored(fwd), scored(alone)) {
		t.Errorf("forwarded: %d %q\nalone: %d %q", fwd.GetScore(), scored(fwd), alone.GetScore(), scored(alone))
	}
	if !slices.Equal(fwd.GetUrls(), alone.GetUrls()) {
		t.Errorf("urls = %q, want %q", fwd.GetUrls(), alone.GetUrls())
	}
	if fwd.GetSha256() == alone.GetSha256() {
		t.Error("sha256 must be that of the file submitted")
	}
	n := note(fwd, analyze.AttachedRuleID)
	if !strings.Contains(n, "alerts@payment-alerts.example.org") || !strings.Contains(n, "outer email 0") {
		t.Errorf("note = %q", n)
	}
}

// In an attached email, a failure from the trusted server counts and a pass
// doesn't: forging a failure gains a sender nothing.
func TestAttachedLoginResults(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(samplesDir, "auth-fail.eml"))
	if err != nil {
		t.Fatal(err)
	}
	if r := run(t, forward(colleague, string(raw))); r.GetScore() != 45 {
		t.Errorf("auth-fail.eml forwarded scores %d, want 45 as on its own: %q", r.GetScore(), scored(r))
	}
	other := strings.ReplaceAll(string(raw), "Authentication-Results: mx.example.com", "Authentication-Results: mx.evil.example")
	if r := run(t, forward(colleague, other)); r.GetScore() != 0 {
		t.Errorf("another server's failures score %d, want 0: %q", r.GetScore(), scored(r))
	}

	// With a proven sender, this link to its own site is only Low.
	const link = "Authentication-Results: mx.example.com; dmarc=pass header.from=example.org\n" +
		"From: Example News <news@example.org>\nTo: user@example.com\nSubject: x\nContent-Type: text/html\n\n" +
		`<a href="https://example.org/a">www.example.net</a>`
	if r := run(t, link); r.GetScore() != 5 {
		t.Fatalf("alone: %d %q, want 5", r.GetScore(), scored(r))
	}
	if r := run(t, forward(colleague, link)); r.GetScore() != 25 {
		t.Errorf("a pass in the attached email was believed: %d %q, want 25", r.GetScore(), scored(r))
	}
}

// Attaching a harmless email must not hide a phishing one around it.
func TestHarmlessAttachedEmailHidesNothing(t *testing.T) {
	outer := "From: Bonus <bonus@win4892.onmicrosoft.com>\nTo: soc@example.com\nSubject: x\n"
	r := run(t, forward(outer, noAuthResults))
	if r.GetVerdict() != pb.Verdict_VERDICT_SUSPICIOUS || !strings.HasPrefix(strings.Join(scored(r), ","), "SENDER_DEFAULT_TENANT_DOMAIN") {
		t.Errorf("%s %q", r.GetVerdict(), scored(r))
	}
	if n := note(r, analyze.AttachedRuleID); !strings.Contains(n, "about the outer one") {
		t.Errorf("note = %q", n)
	}
	// An email inside the attached one is still reported as skipped.
	r = run(t, forward(outer, strings.NewReplacer("boundary=b", "boundary=c", "--b", "--c").Replace(forward(colleague, noAuthResults))))
	if n := note(r, "ATTACHED_EMAIL_SKIPPED"); n == "" {
		t.Error("no note for the nested email")
	}
}

// A decoy that scores higher must not push what the other email holds out of
// the report, and its padding must not either (review of PR #90).
func TestDecoyKeepsOuterEvidence(t *testing.T) {
	const auth = "Authentication-Results: mx.example.com; spf=fail; dkim=fail; dmarc=fail\n"
	var pad strings.Builder
	for i := range 1100 {
		fmt.Fprintf(&pad, "https://pad%d.example.org/%s\n", i, strings.Repeat("x", 1900))
	}
	decoy := auth + "From: X <x@example.org>\nTo: soc@example.com\nSubject: x\n\nhttps://netf1ix.com/ https://app1e.com/\n" + pad.String()
	raw := strings.Replace(forward(colleague, decoy), "Please check this.\n",
		"See https://paypa1.com/real https://amaz0n.com/ https://micros0ft.com/ https://goog1e.com/\n--b\nContent-Disposition: attachment; filename=pay.exe\nContent-Type: application/octet-stream\n\nMZ\n", 1)

	r := run(t, raw)
	if n := note(r, analyze.AttachedRuleID); !strings.Contains(n, "about the attached one") {
		t.Fatalf("the decoy should win here, note = %q", n)
	}
	if !slices.Contains(r.GetUrls(), "https://paypa1.com/real") {
		t.Error("the outer email's link is not in urls")
	}
	if !slices.ContainsFunc(r.GetAttachments(), func(a *pb.Attachment) bool { return a.GetFilename() == "pay.exe" }) {
		t.Error("the outer email's attachment is missing")
	}
	var sum int32
	found := false
	for _, f := range r.GetFindings() {
		sum += f.GetPoints()
		found = found || f.GetRuleId() == "URL_LOOKALIKE_DOMAIN" && f.GetPoints() == 0 &&
			f.GetEvidence() == "outer email: paypa1.com ~ paypal.com"
	}
	if !found {
		t.Error("the outer email's finding is missing")
	}
	// The cap gives the third and fourth 0 points, but they are no less real.
	n := 0
	for _, f := range r.GetFindings() {
		if f.GetRuleId() == "URL_LOOKALIKE_DOMAIN" && strings.HasPrefix(f.GetEvidence(), "outer email: ") {
			n++
		}
	}
	if n != 4 {
		t.Errorf("%d of the outer email's 4 lookalike findings are shown", n)
	}
	if sum != r.GetScore() {
		t.Errorf("points add up to %d, score is %d", sum, r.GetScore())
	}
	if len(r.GetUrls()) > 1000 || proto.Size(r) > 3<<20 {
		t.Errorf("%d urls, %d bytes", len(r.GetUrls()), proto.Size(r))
	}
}

func TestSkippedAttachedEmailIsReported(t *testing.T) {
	two := strings.Replace(forward(colleague, noAuthResults), "\n--b--", "\n--b\nContent-Type: message/rfc822\n\n"+noAuthResults+"\n--b--", 1)
	r := run(t, two)
	if n := note(r, "ATTACHED_EMAIL_SKIPPED"); !strings.Contains(n, "2 attached emails") {
		t.Errorf("note = %q", n)
	}
	if n := note(r, analyze.AttachedRuleID); n != "" {
		t.Errorf("unexpected note %q", n)
	}
	if r = run(t, noAuthResults); note(r, "ATTACHED_EMAIL_SKIPPED") != "" || note(r, analyze.AttachedRuleID) != "" {
		t.Error("an email with nothing attached got a note")
	}
}

// Two emails mean twice the lookups, which must still fit the job timeout.
func TestAttachedEmailSharesDNSBudget(t *testing.T) {
	for _, tt := range []struct {
		name, raw string
		want      time.Duration
	}{
		{"alone", noAuthResults, time.Hour},
		{"forwarded", forward(colleague, noAuthResults), time.Hour / 2},
	} {
		r := &deadlines{Resolver: healthyDNS()}
		if _, err := analyze.Run(context.Background(), []byte(tt.raw), analyze.Deps{Resolver: r, DNSTimeout: time.Hour}); err != nil {
			t.Fatal(err)
		}
		if got := r.longest.Round(time.Minute); got != tt.want {
			t.Errorf("%s: a lookup may take %s, want %s", tt.name, got, tt.want)
		}
	}
}

// deadlines records the longest time any MX lookup was given.
type deadlines struct {
	*dnstest.Resolver
	longest time.Duration
}

func (r *deadlines) LookupMX(ctx context.Context, name string) ([]*net.MX, error) {
	if d, ok := ctx.Deadline(); ok {
		r.longest = max(r.longest, time.Until(d))
	}
	return r.Resolver.LookupMX(ctx, name)
}

// Checks that failed on the email the score isn't from are still reported: it
// might have scored higher with them (#78).
func TestOtherEmailsFailedChecksAreReported(t *testing.T) {
	dns := healthyDNS("example.com", "example.org")
	dns.Err = map[string]error{"slow.example.net": dnstest.Timeout("slow.example.net")}
	outer := "From: Bad <a@slow.example.net>\nReply-To: <<>\nTo: soc@example.com\nSubject: Fwd\n"
	r, err := analyze.Run(context.Background(), []byte(forward(outer, noAuthResults)), analyze.Deps{
		TrustedAuthserv: trusted, Resolver: dns, DNSTimeout: time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !r.GetEmail().GetAttached() {
		t.Fatal("want the score from the attached email")
	}
	for _, id := range []string{"DNS_LOOKUP_FAILED", "PARSE_ERROR"} {
		if n := note(r, id); !strings.HasPrefix(n, "outer email: ") {
			t.Errorf("%s of the outer email = %q, want it reported", id, n)
		}
	}
}
