package email_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/AidanL23/phishcheck/internal/email"
)

// linkFixture packs the extraction cases into one HTML body.
const linkFixture = `From: a@example.org
MIME-Version: 1.0
Content-Type: text/html; charset=utf-8

<html><body>
<a href="https://example.com/a?x=1&amp;y=2">Account</a>
<A HREF="HTTPS://Example.com:443/b">upper case</A>
<a href="https://example.com/b">same URL as the line above</a>
<form action="http://example.net/post"></form>
<img src="http://example.net/pixel.png">
<iframe src="http://example.net/frame"></iframe>
<p>Or visit http://example.org/bare.</p>
<a href="mailto:help@example.org">mail us</a>
<a href="/relative">relative</a>
<a name="top">no href</a>
<!-- <a href="http://example.org/commented">hidden</a> -->
<script src="http://example.org/script.js"></script>
</body></html>
`

// TestURLsFromHTML asserts the exact list, so both a missed URL and an extra
// one fail. This list becomes Report.urls on Day 5.
func TestURLsFromHTML(t *testing.T) {
	m, err := email.Parse([]byte(linkFixture), email.Options{})
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	// Elements come first in document order, then bare URLs from the page text.
	// The duplicate /b keeps its first spelling.
	want := []string{
		"https://example.com/a?x=1&y=2",
		"HTTPS://Example.com:443/b",
		"http://example.net/post",
		"http://example.net/pixel.png",
		"http://example.net/frame",
		"http://example.org/bare",
	}
	if got := m.URLs(); !slices.Equal(got, want) {
		t.Errorf("URLs\n got: %q\nwant: %q", got, want)
	}
}

// TestURLsFromTextAndHTML: the exact list from a text part, with a URL that is
// also in the HTML part returned once. Parse reads HTML parts first.
func TestURLsFromTextAndHTML(t *testing.T) {
	raw := `From: a@example.org
MIME-Version: 1.0
Content-Type: multipart/alternative; boundary="b1"

--b1
Content-Type: text/plain; charset=utf-8

See https://example.com/shared, then HTTP://Example.net:80/a.
(http://example.org/paren) [http://example.org/square]
--b1
Content-Type: text/html; charset=utf-8

<a href="https://example.com/shared">open</a>
--b1--
`
	m, err := email.Parse([]byte(raw), email.Options{})
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	want := []string{
		"https://example.com/shared",
		"HTTP://Example.net:80/a",
		"http://example.org/paren",
		"http://example.org/square",
	}
	if got := m.URLs(); !slices.Equal(got, want) {
		t.Errorf("URLs\n got: %q\nwant: %q", got, want)
	}
}

// parseHTML parses body as a single text/html email.
func parseHTML(t *testing.T, body string) *email.Message {
	t.Helper()
	m, err := email.Parse([]byte("From: a@example.org\nContent-Type: text/html; charset=utf-8\n\n"+body), email.Options{})
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	return m
}

// TestLinksSurviveDeepNesting: html.Parse gives up past 512 open elements, but
// a mail client still shows the link, so it must still be extracted.
func TestLinksSurviveDeepNesting(t *testing.T) {
	m := parseHTML(t, strings.Repeat("<div>", 600)+
		`<a href="http://example.net/a">pay<b>pal</b>.com</a> or http://example.net/bare`+
		`<form action="http://example.net/post"></form><script>"http://example.net/script"</script>`)

	want := []string{"http://example.net/a", "http://example.net/post", "http://example.net/bare"}
	if got := m.URLs(); !slices.Equal(got, want) {
		t.Errorf("URLs\n got: %q\nwant: %q", got, want)
	}
	// LINK_TEXT_MISMATCH needs the anchor text too.
	if len(m.Links) == 0 || m.Links[0].Text != "paypal.com" {
		t.Errorf("links = %+v, want first Text %q", m.Links, "paypal.com")
	}
	if len(m.ParseErrors) != 1 {
		t.Errorf("ParseErrors = %q, want the nesting error", m.ParseErrors)
	}
}

// TestLinkCapKeepsAnchors: padding must not push the link the reader clicks
// past the cap.
func TestLinkCapKeepsAnchors(t *testing.T) {
	var images strings.Builder
	for i := range 1000 {
		fmt.Fprintf(&images, `<img src="http://example.com/%d.png">`, i)
	}
	var areas strings.Builder
	for i := range 1000 {
		fmt.Fprintf(&areas, `<area href="http://example.com/%d">`, i)
	}
	for name, padding := range map[string]string{
		"distinct images": images.String(),
		"distinct areas":  areas.String(),
		"repeated anchor": strings.Repeat(`<a href="http://example.com/">x</a>`, 1000),
	} {
		t.Run(name, func(t *testing.T) {
			m := parseHTML(t, padding+`<a href="http://example.net/bad">go</a>`)
			if !slices.Contains(m.URLs(), "http://example.net/bad") {
				t.Errorf("the last anchor was dropped; ParseErrors = %q", m.ParseErrors)
			}
			if len(m.Links) > 1000 {
				t.Errorf("kept %d links, want at most 1000", len(m.Links))
			}
		})
	}
}

// TestLinkCapTextRepeats: repeats of one bare URL must not use up the room
// before a later one is seen.
func TestLinkCapTextRepeats(t *testing.T) {
	body := strings.Repeat("http://example.com/\n", 1001) + "http://example.net/bad\n"
	m, err := email.Parse([]byte("From: a@example.org\nContent-Type: text/plain; charset=utf-8\n\n"+body), email.Options{})
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	want := []string{"http://example.com/", "http://example.net/bad"}
	if got := m.URLs(); !slices.Equal(got, want) {
		t.Errorf("URLs\n got: %q\nwant: %q", got, want)
	}
}

// TestTextProofpointV3IsFast: cut links that share one far end marker must not
// each read up to it: this body took 13 times as long as one with no marker.
func TestTextProofpointV3IsFast(t *testing.T) {
	const cut = "https://urldefense.com/v3/__)"
	for name, end := range map[string]string{
		"no signature":      "__;" + strings.Repeat("a", 2100),
		"space before it":   " " + strings.Repeat("b", 200) + "__;!!abc!sig$",
		"signature, no end": "__;!" + strings.Repeat("a", 2100),
	} {
		block := strings.Repeat(cut, 60) + end + "\n"
		parse := func(block string) time.Duration {
			raw := "From: a@b.com\nContent-Type: text/plain\n\n" + strings.Repeat(block, 3<<20/len(block))
			start := time.Now()
			if _, err := email.Parse([]byte(raw), email.Options{}); err != nil {
				t.Fatal(err)
			}
			return time.Since(start)
		}
		// Against the same body with no marker, so a slow machine is fine.
		plain, marked := parse(strings.ReplaceAll(block, "__;", "xx;")), parse(block)
		if marked > 5*plain {
			t.Errorf("%s: took %v, and %v with no marker", name, marked, plain)
		}
	}
}

// TestTextProofpointV3: a v3 link in plain text runs to its end marker, past
// characters that end any other link, so it can be decoded (#58).
func TestTextProofpointV3(t *testing.T) {
	const pp = "https://urldefense.com/v3/__"
	far := pp + "https://evil.net/a(" + strings.Repeat("b)", 5000) + "__;!!abc!sig$"
	for _, tt := range []struct {
		name, body string
		want       []string // every link found
		host       string   // where the first one leads; "" if it can't be decoded
	}{
		{"parenthesis in the target", "See " + pp + "https://evil.net/a(b)*c__;Kw!!abc!sig$ now",
			[]string{pp + "https://evil.net/a(b)*c__;Kw!!abc!sig$"}, "evil.net"},
		{"bracket and quotes, .us, upper case", `HTTPS://URLDefense.us/v3/__https://evil.net/[a]'b"<c>__;!!abc!sig$.`,
			[]string{`HTTPS://URLDefense.us/v3/__https://evil.net/[a]'b"<c>__;!!abc!sig$`}, "evil.net"},
		{"in parentheses", "(" + pp + "https://evil.net/a(b)__;!!abc!sig$)",
			[]string{pp + "https://evil.net/a(b)__;!!abc!sig$"}, "evil.net"},
		{"nothing to skip", pp + "https://evil.net/a__;!!abc!sig$) x",
			[]string{pp + "https://evil.net/a__;!!abc!sig$"}, "evil.net"},
		// Cut where any other link is.
		{"no end marker", pp + "https://evil.net/a(b)*c", []string{pp + "https://evil.net/a(b"}, ""},
		{"end marker after a space", pp + "https://evil.net/a(b) c__;Kw!!abc!sig$", []string{pp + "https://evil.net/a(b"}, ""},
		{"end marker with no signature", pp + "https://evil.net/a(b)__;Kw", []string{pp + "https://evil.net/a(b"}, ""},
		{"end marker too far away", far, []string{pp + "https://evil.net/a(b"}, ""},
		{"another site", "https://evil.net/v3/__a)b__;!!abc!sig$", []string{"https://evil.net/v3/__a"}, ""},
		// The longer link must not hide one inside it.
		{"another link before the end marker", pp + "https://a.com/x)https://evil.net/__;!!abc!sig$",
			[]string{pp + "https://a.com/x)https://evil.net/__;!!abc!sig$", "https://evil.net/__;!!abc!sig$"}, "a.com"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			m, err := email.Parse([]byte("From: a@b.com\nContent-Type: text/plain\n\n"+tt.body+"\n"), email.Options{})
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, l := range m.Links {
				got = append(got, l.Href)
			}
			if !slices.Equal(got, tt.want) {
				t.Fatalf("links = %q, want %q", got, tt.want)
			}
			if _, host, _ := email.Unwrap(got[0]); host != tt.host {
				t.Errorf("leads to %q, want %q", host, tt.host)
			}
		})
	}
}

// TestHostFromBrowserSpelledURL: a mail client opens these, so each must get
// a Host even though url.Parse alone rejects it.
func TestHostFromBrowserSpelledURL(t *testing.T) {
	for href, host := range map[string]string{
		"http://203.0.113.9/%zz":     "203.0.113.9",
		"http://203.0.113.9/a#%":     "203.0.113.9",
		"http://203.0.113.9/a&#10;b": "203.0.113.9",
		"http://203.0.113.9/a&#1;b":  "203.0.113.9",
		"&#1;http://203.0.113.9/":    "203.0.113.9",
		"http://paypa1.com/a&#9;b":   "paypa1.com",
		"http://203.0.113&#10;.9/":   "203.0.113.9",
		"ht&#9;tp://example.net/":    "example.net",
		"http://ex%zz.com/":          "", // a bad escape in the host opens nowhere
		"//ex%zz.com/":               "",
		"http://ex%2Fa.com/":         "",
		"http://[2001:db8::1]/a":     "2001:db8::1",

		"http://paypa%6C.com/":       "paypal.com",
		"http://203.0.113%2E9/":      "203.0.113.9",
		"https://[tag]@bit.ly/abc":   "bit.ly",
		"http://a%zz>b@example.net/": "example.net",
		`http:\\203.0.113.9\a`:       "203.0.113.9",
		// "\" ends the host in a browser, so this goes to evil.net.
		`HTTP://evil.net\@paypal.com/`: "evil.net",

		// A browser folds the host before using it: fullwidth letters and the
		// ideographic and halfwidth full stops spell an ordinary ASCII domain.
		"http://ｐａｙｐａｌ．ｃｏｍ/":    "paypal.com",
		"http://paypal。com。/":   "paypal.com",
		"http://paypal｡com/":    "paypal.com",
		"http://%EF%BD%90.com/": "p.com",
		// Folding must not move where the host ends: browsers reject these.
		"http://a／b.example.net/": "",
		"http://a＠example.net/":   "",
		"http://℀.example.net/":   "",
	} {
		m := parseHTML(t, `<a href="`+href+`">go</a>`)
		if len(m.Links) != 1 || m.Links[0].Host != host {
			t.Errorf("%s: links = %+v, want Host %q", href, m.Links, host)
			continue
		}
		if host == "" {
			continue
		}
		if len(m.ParseErrors) != 0 || len(m.URLs()) != 1 {
			t.Errorf("%s: ParseErrors = %q, URLs = %q", href, m.ParseErrors, m.URLs())
		}
	}
}

// TestAnchorTextAtBlockTags: a block element starts a new line or cell on
// screen, so text on either side of it is not one word (#50); inline tags
// still join, so a domain split across them reads whole. The deep-nesting
// fallback (tokenizeHTMLLinks) must give the same text.
func TestAnchorTextAtBlockTags(t *testing.T) {
	body := `<a href="http://example.com/1"><div>this month.</div><div>Read more</div></a>` +
		`<a href="http://example.com/2"><table><tr><td>Rated 3.</td><td>9 stars</td></tr></table></a>` +
		`<a href="http://example.com/3">line one.<br>Read</a>` +
		`<a href="http://example.com/4">pay<b>pal</b><span>.com</span><font>/login</font></a>`
	// A NUL in the text, which the tokenizer passes through, can't fake a
	// block edge.
	body += `<a href="http://example.com/5">pay` + "\x00" + `pal.com</a>` +
		`<a href="http://example.com/6"><div>www.payp</div><div>al.com</div></a>` +
		"<a href=\"http://example.com/7\"><table><tr><td> Visit paypal\n</td>\n <td>\n.com</td></tr></table></a>" +
		`<a href="http://example.com/8"><div style="display:inline">s</div><div>potify.com</div></a>`
	want := []string{"this month. Read more", "Rated 3. 9 stars", "line one. Read", "paypal.com/login", "paypal.com",
		"www.payp al.com", "Visit paypal .com", "s potify.com"}
	// Glued has nothing at a block tag, nor the whitespace beside it; "" when
	// the text has no block tag.
	wantGlued := []string{"this month.Read more", "Rated 3.9 stars", "line one.Read", "", "",
		"www.paypal.com", "Visit paypal.com", "spotify.com"}
	for name, html := range map[string]string{
		"parsed":    body,
		"tokenized": strings.Repeat("<div>", 600) + body,
	} {
		t.Run(name, func(t *testing.T) {
			var got, glued []string
			for _, l := range parseHTML(t, html).Links {
				got = append(got, l.Text)
				glued = append(glued, l.Glued)
			}
			if !slices.Equal(got, want) || !slices.Equal(glued, wantGlued) {
				t.Errorf("texts = %q, want %q\nglued = %q, want %q", got, want, glued, wantGlued)
			}
		})
	}
}

// TestNestedAnchorText: a click on the inner link goes to it, so its text is
// its own. Copying it into every outer link also grew memory with
// links times text. An <a> with no href is not a link and its text stays.
func TestNestedAnchorText(t *testing.T) {
	m := parseHTML(t, `<a href="http://example.com/1">one<object><a href="http://example.com/2">two</a></object></a>`+
		`<a href="http://example.com/3">three<object><a name="x">four</a></object></a>`)
	var got []string
	for _, l := range m.Links {
		got = append(got, l.Text)
	}
	if want := []string{"one", "two", "threefour"}; !slices.Equal(got, want) {
		t.Errorf("texts = %q, want %q", got, want)
	}
}
func TestURLsClipped(t *testing.T) {
	long := "http://evil.example.net/" + strings.Repeat("a", 10000)
	m := &email.Message{Links: []email.Link{{Href: long, Host: "evil.example.net"}}}

	got := m.URLs()
	if len(got) != 1 || len(got[0]) > email.MaxURLBytes+30 || !strings.HasSuffix(got[0], " more bytes]") {
		t.Errorf("URLs() = %d entries, first is %d bytes", len(got), len(got[0]))
	}
}
