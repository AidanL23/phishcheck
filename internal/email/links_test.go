package email_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"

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
	// Joined has no gap where a block starts with a dot or hyphen or ends
	// with a hyphen, which CSS can draw inline as one word; "" when it is the
	// same as Text. Sentences stay apart (review of PR #53). A NUL in the
	// text, which the tokenizer passes through, can't fake a block edge.
	body += `<a href="http://example.com/5">pay` + "\x00" + `pal.com</a>` +
		`<a href="http://example.com/6"><div>portal.acme-corp</div><div>.com</div></a>` +
		`<a href="http://example.com/7"><div>portal.acme-</div><div>corp</div><div>-x.com</div></a>` +
		`<a href="http://example.com/8"><div>Your order has shipped.</div><div>UPS tracking</div></a>` +
		"<a href=\"http://example.com/9\"><table><tr><td> paypal\n</td>\n <td>\n.com</td></tr></table></a>" +
		// After a dot, one lowercase word joins; more words or a capital
		// is the next sentence.
		`<a href="http://example.com/10">www.paypal.<div>com/login</div></a>` +
		`<a href="http://example.com/11"><p>Valable 48 heures.</p><p>se connecter</p></a>` +
		`<a href="http://example.com/12">paypal.<div>COM</div></a>` +
		`<a href="http://example.com/13"><table><tr><td>185.220.</td><td>101.4</td></tr></table></a>` +
		`<a href="http://example.com/14"><div>after 30s.</div><div>How?</div></a>` +
		// A label split with nothing typed between joins; a word with no
		// dot, a whole TLD, a path or a typed space before the next block
		// doesn't.
		`<a href="http://example.com/15"><div>www.irs.g</div><div>ov/refund</div></a>` +
		`<a href="http://example.com/16"><div>Visit</div><div>example.com</div></a>` +
		`<a href="http://example.com/17"><div>mercadopago.com</div><div>paypal</div></a>` +
		`<a href="http://example.com/18"><div>x.com/login</div><div>example.com</div></a>` +
		`<a href="http://example.com/19">acmerewards.com <div>www.paypal</div></a>` +
		`<a href="http://example.com/20"><div>www.irs.</div><div>Gov</div></a>` +
		// A sentence before a number stays apart, and only a digit goes
		// on a number. Touching drops whitespace at block edges too.
		"<a href=\"http://example.com/21\"><table><tr><td>Mutual.</td>\n<td>185.</td><td>220.101.4</td></tr></table></a>" +
		"<a href=\"http://example.com/22\"><div>Your order has shipped.</div>\n<div>185.2</div><div>20.101.</div><div>4</div></a>" +
		"<a href=\"http://example.com/23\"><table><tr><td>payp</td>\n<td>al.com</td></tr></table></a>" +
		"<a href=\"http://example.com/24\"><table><tr><td>www.irs.g</td>\n<td>ov</td></tr></table></a>" +
		"<a href=\"http://example.com/25\"><div>185.220.101.</div>\n<div>4</div>\n<div>com</div></a>" +
		// A label going on joins the lone words a block cut before it too,
		// up to a whole domain or a phrase.
		"<a href=\"http://example.com/26\"><div>acmerewards.com</div><div>www.irs.g</div><div>ov</div></a>" +
		"<a href=\"http://example.com/27\"><div>payp</div><div>al.c</div><div>om</div></a>" +
		"<a href=\"http://example.com/28\"><div>Click here</div><div>p</div><div>ay</div><div>pal.c</div><div>om</div></a>" +
		"<a href=\"http://example.com/29\"><table><tr><td>18</td><td>5.220.1</td><td>01.4</td></tr></table></a>" +
		"<a href=\"http://example.com/30\"><div>Visit</div><div>185.220.1</div><div>01.4</div></a>" +
		// A TLD goes on to a longer one, but not into a word.
		"<a href=\"http://example.com/31\"><div>paypal.c</div><div>o</div><div>m</div></a>" +
		"<a href=\"http://example.com/32\"><div>paypal.co</div><div>m</div></a>" +
		"<a href=\"http://example.com/33\"><table><tr><td>example.com</td><td>Company</td></tr></table></a>" +
		// A block styled inline draws as inline: no gap. The last display
		// wins, and a <br> breaks the line whatever its style.
		"<a href=\"http://example.com/34\"><div style=\"display:inline\">s</div><div style=\"display:inline\">potify.com</div></a>" +
		"<a href=\"http://example.com/35\"><table><tr><td style=\"color:red; DISPLAY: Inline-Block\">s</td><td style=\"display:inline-block\">potify.com</td></tr></table></a>" +
		"<a href=\"http://example.com/36\"><div style=\"display:inline;display:block\">s</div><div>potify.com</div></a>" +
		"<a href=\"http://example.com/37\"><div style=\"display:inline\">s<br style=\"display:inline\">potify.com</div></a>" +
		// A lone word before a split domain may be a word of its own, so
		// Apart has the domain read from after each word joined on.
		"<a href=\"http://example.com/38\"><div>Visit</div><div>paypal.c</div><div>om</div></a>" +
		"<a href=\"http://example.com/39\"><div>Click</div><div>here</div><div>paypal.c</div><div>om</div></a>" +
		"<a href=\"http://example.com/40\"><div>Visit</div><div>payp</div><div>al.c</div><div>om/login</div></a>"
	want := []string{"this month. Read more", "Rated 3. 9 stars", "line one. Read", "paypal.com/login", "paypal.com",
		"portal.acme-corp .com", "portal.acme- corp -x.com", "Your order has shipped. UPS tracking", "paypal .com",
		"www.paypal. com/login", "Valable 48 heures. se connecter", "paypal. COM",
		"185.220. 101.4", "after 30s. How?",
		"www.irs.g ov/refund", "Visit example.com", "mercadopago.com paypal", "x.com/login example.com", "acmerewards.com www.paypal", "www.irs. Gov",
		"Mutual. 185. 220.101.4", "Your order has shipped. 185.2 20.101. 4", "payp al.com", "www.irs.g ov", "185.220.101. 4 com",
		"acmerewards.com www.irs.g ov", "payp al.c om", "Click here p ay pal.c om", "18 5.220.1 01.4", "Visit 185.220.1 01.4",
		"paypal.c o m", "paypal.co m", "example.com Company",
		"spotify.com", "spotify.com", "s potify.com", "s potify.com",
		"Visit paypal.c om", "Click here paypal.c om", "Visit payp al.c om/login"}
	wantJoined := []string{"", "", "", "", "", "portal.acme-corp.com", "portal.acme-corp-x.com", "", "paypal.com",
		"www.paypal.com/login", "", "", "185.220.101.4", "",
		"www.irs.gov/refund", "", "", "", "", "",
		"Mutual. 185.220.101.4", "Your order has shipped. 185.220.101.4", "", "www.irs.gov", "185.220.101.4 com",
		"acmerewards.com www.irs.gov", "paypal.com", "Click here paypal.com", "185.220.101.4", "Visit 185.220.101.4", "paypal.com", "paypal.com", "",
		"", "", "", "",
		"Visitpaypal.com", "Clickherepaypal.com", "Visitpaypal.com/login"}
	// Glued has no gap at any block tag, as main read it; "" when it is
	// Text or Joined.
	wantGlued := []string{"this month.Read more", "Rated 3.9 stars", "line one.Read", "", "", "", "", "Your order has shipped.UPS tracking",
		"", "", "Valable 48 heures.se connecter", "paypal.COM", "", "after 30s.How?",
		"", "Visitexample.com", "mercadopago.compaypal", "x.com/loginexample.com", "", "www.irs.Gov",
		"", "", "", "", "", "acmerewards.comwww.irs.gov", "", "Click herepaypal.com", "", "Visit185.220.101.4", "", "", "example.comCompany",
		"", "", "spotify.com", "spotify.com",
		"", "", ""}
	// Touching has no whitespace at a block's edge either, as cells draw
	// it; "" when it is Text, Joined or Glued.
	wantTouching := []string{"", "", "", "", "", "", "", "",
		"", "", "", "", "", "",
		"", "", "", "", "acmerewards.comwww.paypal", "",
		"Mutual.185.220.101.4", "Your order has shipped.185.220.101.4", "paypal.com", "", "185.220.101.4com", "", "", "", "", "", "", "", "",
		"", "", "", "",
		"", "", ""}
	// Apart has a line for each word that pulled lone words in: that
	// word, then the word from after each, longest first; "" when none.
	wantApart := []string{"", "", "", "", "", "", "", "",
		"", "", "", "", "", "",
		"", "", "", "", "", "",
		"", "", "", "", "", "", "paypal.com al.com", "paypal.com aypal.com pal.com", "185.220.101.4 5.220.101.4", "", "", "", "",
		"", "", "", "",
		"Visitpaypal.com paypal.com", "Clickherepaypal.com herepaypal.com paypal.com", "Visitpaypal.com/login paypal.com/login al.com/login"}
	for name, html := range map[string]string{
		"parsed":    body,
		"tokenized": strings.Repeat("<div>", 600) + body,
	} {
		t.Run(name, func(t *testing.T) {
			var got, joined, glued, touching, apart []string
			for _, l := range parseHTML(t, html).Links {
				got = append(got, l.Text)
				joined = append(joined, l.Joined)
				glued = append(glued, l.Glued)
				touching = append(touching, l.Touching)
				apart = append(apart, l.Apart)
			}
			if !slices.Equal(got, want) || !slices.Equal(joined, wantJoined) || !slices.Equal(glued, wantGlued) || !slices.Equal(touching, wantTouching) || !slices.Equal(apart, wantApart) {
				t.Errorf("texts = %q, want %q\njoined = %q, want %q\nglued = %q, want %q\ntouching = %q, want %q\napart = %q, want %q",
					got, want, joined, wantJoined, glued, wantGlued, touching, wantTouching, apart, wantApart)
			}
		})
	}
}

// TestApartCapped: Apart keeps 20 words (maxApart), each joined word before
// the words from after its cuts, one line each, and each word at most 253
// bytes, so a huge anchor can't copy itself once per cut.
func TestApartCapped(t *testing.T) {
	const maxApart = 20
	var b strings.Builder
	b.WriteString(`<a href="http://example.com/">`)
	for i := range maxApart {
		fmt.Fprintf(&b, "<div>w</div><div>%c.c</div><div>om</div>", 'a'+i)
	}
	b.WriteString(`</a><a href="http://example.com/"><div>w</div><div>` + strings.Repeat("x", 300) + `.c</div><div>om</div></a>`)
	// One word cut 25 times stops at 20 too.
	b.WriteString(`<a href="http://example.com/">` + strings.Repeat("<div>p</div>", 25) + `<div>q.c</div><div>om</div></a>`)
	links := parseHTML(t, b.String()).Links
	lines := strings.Split(links[0].Apart, "\n")
	if n := len(strings.Fields(links[0].Apart)); n != maxApart || len(lines) != maxApart/2 || lines[0] != "wa.com a.com" || lines[9] != "wj.com j.com" {
		t.Errorf("apart = %d words in %d lines %q, want %d in %d: wa.com a.com to wj.com j.com", n, len(lines), lines, maxApart, maxApart/2)
	}
	if got, want := links[1].Apart, "w"+strings.Repeat("x", 252)+" "+strings.Repeat("x", 253); got != want {
		t.Errorf("apart = %q, want %q", got, want)
	}
	if words := strings.Fields(links[2].Apart); len(words) != maxApart || words[0] != strings.Repeat("p", 25)+"q.com" || words[19] != strings.Repeat("p", 6)+"q.com" {
		t.Errorf("apart = %q, want %d words from %sq.com", words, maxApart, strings.Repeat("p", 25))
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
