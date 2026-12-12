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

// TestFoldedLinkHost: the domain rules compare the host a browser opens, not
// the fullwidth or ideographic-dot spelling in the href.
func TestFoldedLinkHost(t *testing.T) {
	for _, tt := range []struct {
		name string
		rule Rule
		body string
		want int
	}{
		{"fullwidth lookalike", urlLookalikeDomain{}, `<a href="http://ｐａｙｐａ１.com/">go</a>`, 1},
		{"ideographic-dot lookalike", urlLookalikeDomain{}, `<a href="http://paypa1。com/">go</a>`, 1},
		{"mismatch: fullwidth href is the site the text names", linkTextMismatch{},
			`<a href="http://ｐａｙｐａｌ.com/">paypal.com</a>`, 0},
		{"mismatch: ideographic-dot href is the site the text names", linkTextMismatch{},
			`<a href="http://paypal。com/">paypal.com</a>`, 0},
		{"mismatch: fullwidth href is another site", linkTextMismatch{},
			`<a href="http://ｅｖｉｌ。net/">paypal.com</a>`, 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			m, err := email.Parse([]byte("From: a@example.org\nContent-Type: text/html; charset=utf-8\n\n"+tt.body), email.Options{})
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			if got := check(tt.rule, m); len(got) != tt.want {
				t.Errorf("got %+v, want %d findings", got, tt.want)
			}
		})
	}
}

// TestFoldedIPEvidence: the evidence spells out a disguised IP host from the
// href as written, which Link.Host no longer is.
func TestFoldedIPEvidence(t *testing.T) {
	for href, want := range map[string]string{
		"http://１９２.１６８.１.１/":  "http://１９２.１６８.１.１/ (browsers read host １９２.１６８.１.１ as 192.168.1.1)",
		"http://192。168。1。1/":  "http://192。168。1。1/ (browsers read host 192。168。1。1 as 192.168.1.1)",
		"http://192.168.1.1./": "http://192.168.1.1./",
	} {
		m, err := email.Parse([]byte("From: a@example.org\nContent-Type: text/html; charset=utf-8\n\n<a href=\""+href+"\">go</a>"), email.Options{})
		if err != nil {
			t.Fatalf("%s: Parse: %v", href, err)
		}
		if got := check(urlIPHost{}, m); len(got) != 1 || got[0].Evidence != want {
			t.Errorf("%s: got %+v, want evidence %q", href, got, want)
		}
	}
}

// TestInvisibleHostChars: a browser drops soft hyphens, zero-width spaces and
// the like from a host, so they must not hide it from the rules.
func TestInvisibleHostChars(t *testing.T) {
	for _, tt := range []struct {
		name string
		rule Rule
		href string
	}{
		{"lookalike", urlLookalikeDomain{}, "http://p­aypa1.com/"},
		{"shortener", urlShortener{}, "http://bit​.ly/abc"},
		{"ip", urlIPHost{}, "http://192.168⁠.1.1/"},
		{"percent-encoded", urlLookalikeDomain{}, "http://p%C2%ADaypa1.com/"},
		{"variation selector", urlShortener{}, "http://bit️.ly/abc"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			m, err := email.Parse([]byte("From: a@example.org\nContent-Type: text/html; charset=utf-8\n\n<a href=\""+tt.href+"\">go</a>"), email.Options{})
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			if got := check(tt.rule, m); len(got) != 1 {
				t.Errorf("got %+v, want 1 finding: links = %+v", got, m.Links)
			}
		})
	}
}
