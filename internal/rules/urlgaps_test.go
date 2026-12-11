package rules

import (
	"testing"

	"github.com/AidanL23/phishcheck/internal/email"
)

// TestIPHostGaps runs real message bodies through the parser, because each of
// these hid an IP host somewhere between extraction and the rule.
func TestIPHostGaps(t *testing.T) {
	const textType, htmlType = "text/plain", "text/html"
	for _, tt := range []struct{ name, contentType, body string }{
		{"IPv6 in text", textType, "log in at http://[2001:db8::1]/login today"},
		{"IPv6 with userinfo in text", textType, "http://paypal.com@[2001:db8::1]/"},
		{"IPv6 with zone ID", textType, "http://[fe80::1%25eth0]/login"},
		{"IPv6 in parentheses", textType, "(see http://[2001:db8::1])"},
		{"fullwidth digits", htmlType, `<a href="http://１９２.１６８.１.１/">go</a>`},
		{"ideographic full stops", htmlType, `<a href="http://192。168。1。1/">go</a>`},
		{"no slashes", htmlType, `<a href="http:185.220.101.4">go</a>`},
		{"three slashes", htmlType, `<a href="http:///185.220.101.4/login">go</a>`},
		{"four slashes", htmlType, `<a href="http:////185.220.101.4/">go</a>`},
		{"backslashes", htmlType, `<a href="http:\\\185.220.101.4/">go</a>`},
		{"one slash", htmlType, `<a href="https:/185.220.101.4/a">go</a>`},
		{"image map area", htmlType, `<map name="m"><area href="http://185.220.101.4/"></map>`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			raw := "From: a@example.org\nContent-Type: " + tt.contentType + "; charset=utf-8\n\n" + tt.body
			m, err := email.Parse([]byte(raw), email.Options{})
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			if got := check(urlIPHost{}, m); len(got) != 1 {
				t.Fatalf("got %d findings, want 1: links = %+v", len(got), m.Links)
			}
		})
	}
}

// TestSenderDomainNoTLD: a single label is not a domain anyone can send
// internet mail from. IP literals and unparsed headers are not that.
func TestSenderDomainNoTLD(t *testing.T) {
	for _, tt := range []struct {
		headers string
		want    int
	}{
		{"From: <no-reply@teuiokskhhxkpq>", 1},
		{"From: a@example.org\nReply-To: b@localhost", 1},
		{"From: a@example.org", 0},
		{"From: a@[192.0.2.1]", 0},
		{"From: a@[IPv6:2001:db8::1]", 0},
		{"From: not an address", 0},
	} {
		m, err := email.Parse([]byte(tt.headers+"\n\nhi"), email.Options{})
		if err != nil {
			t.Fatalf("%q: Parse: %v", tt.headers, err)
		}
		if got := check(senderNoTLD{}, m); len(got) != tt.want {
			t.Errorf("%q: got %+v, want %d findings", tt.headers, got, tt.want)
		}
	}
}
