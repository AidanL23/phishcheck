package rules

import (
	"context"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/AidanL23/phishcheck/internal/dnstest"
	"github.com/AidanL23/phishcheck/internal/email"
)

// evidenceOf runs every rule, DNS included, on raw and returns the findings.
func evidenceOf(t *testing.T, raw string) []Finding {
	t.Helper()
	m, err := email.Parse([]byte(raw), email.Options{})
	if err != nil {
		t.Fatal(err)
	}
	var out []Finding
	for _, r := range append(All(), DNS(&dnstest.Resolver{}, time.Second)...) {
		out = append(out, r.Check(context.Background(), m)...)
	}
	return out
}

func totalEvidence(fs []Finding) int {
	n := 0
	for _, f := range fs {
		n += len(f.Evidence)
	}
	return n
}

// #46: rules build evidence before analyze cuts it to 2 KB. The brand rule
// quoted a 17 MB name once per brand, and %q writes U+0001 as four bytes,
// so one email made a worker hold 816 MB.
func TestHugeNameEvidenceIsSmall(t *testing.T) {
	brands := "PayPal Microsoft Apple Amazon Netflix DocuSign DHL Chase "
	name := brands + strings.Repeat("\x01", 17<<20)
	raw := "From: =?UTF-8?B?" + base64.StdEncoding.EncodeToString([]byte(name)) + "?= <x@evil.net>\r\n\r\nbody\r\n"

	fs := evidenceOf(t, raw)
	if n := totalEvidence(fs); n > 100<<10 {
		t.Errorf("evidence totals %d KB, want under 100 KB", n>>10)
	}
	brandFindings := 0
	for _, f := range fs {
		if f.RuleID != "DISPLAY_NAME_BRAND_MISMATCH" {
			continue
		}
		brandFindings++
		// The cut is on the name, so the address and brand stay visible.
		if !strings.Contains(f.Evidence, "<x@evil.net> (brand: ") {
			t.Errorf("evidence lost the address or brand: %.300q", f.Evidence)
		}
	}
	if want := len(brandsInName(brands)); brandFindings != want || want < 5 {
		t.Errorf("%d brand findings, want one per brand in the name (%d)", brandFindings, want)
	}
}

// The other parts of an email a rule quotes: an address, a domain, an href.
// 1 MB is enough: before the cuts, each case quoted it in full at least
// once, so the 100 KB check failed.
func TestHugePartEvidenceIsSmall(t *testing.T) {
	huge := strings.Repeat("a", 1<<20)
	for name, raw := range map[string]string{
		"address": "From: PayPal <" + huge + "@evil.net>\r\nReply-To: " + huge + "@other.net\r\n\r\nbody\r\n",
		"domain with no TLD (and its parse error)": "From: x@" + huge + "\r\n\r\nbody\r\n",
		"name with an embedded address":            "From: \"john@paypal.com " + huge + "\" <x@evil.net>\r\n\r\nbody\r\n",
		"href": "From: a@evil.net\r\nContent-Type: text/html\r\n\r\n" +
			"<a href=\"http://192.0.2.1/" + huge + "\">paypal.com</a>\r\n",
	} {
		t.Run(name, func(t *testing.T) {
			fs := evidenceOf(t, raw)
			if len(fs) < 2 {
				t.Fatalf("%d findings; the case should fire rules that quote the huge part", len(fs))
			}
			if n := totalEvidence(fs); n > 100<<10 {
				t.Errorf("evidence totals %d KB, want under 100 KB", n>>10)
			}
		})
	}
}

// The cuts only touch values longer than any honest one.
func TestOrdinaryEvidenceUnchanged(t *testing.T) {
	name := strings.Repeat("n", 180)            // with the prefix below, 191 bytes: under the 200-byte cut
	addr := strings.Repeat("a", 240) + "@b.com" // 246 bytes, under the 254 limit
	if got, want := fromEvidence("Pay\u200bPal "+name, addr), `"Pay\u200bPal `+name+`" <`+addr+`>`; got != want {
		t.Errorf("fromEvidence changed an ordinary value:\n got %s\nwant %s", got, want)
	}
	url := "http://192.0.2.1/" + strings.Repeat("p", 1000)
	if got := (destination{href: url}).shown(); got != url {
		t.Errorf("shown cut a %d-byte URL", len(url))
	}
}
