package rules

import (
	"fmt"
	"strings"
	"testing"
	"time"

	pb "github.com/AidanL23/phishcheck/gen/go/phishcheck/v1"
	"github.com/AidanL23/phishcheck/internal/email"
)

// TestSenderDomainUnrelated: the sender's domain must appear nowhere: not in
// the sender's name, the subject, the text or a link (#70). Each quiet row
// puts it in one place, or is a sender the rule can't judge.
func TestSenderDomainUnrelated(t *testing.T) {
	const none = pb.Severity_SEVERITY_UNSPECIFIED // no finding
	const rich = `<img src="https://cdn.example.net/a.png"><p>Your wallet needs an update.</p><a href="https://login.example.net/x">Update</a>`
	html := func(s string) string { return "Content-Type: text/html; charset=utf-8\r\n\r\n" + s }
	text := func(s string) string { return "Content-Type: text/plain; charset=utf-8\r\n\r\n" + s }
	for _, tt := range []struct {
		name, from, subject, body string
		want                      pb.Severity
	}{
		{"nowhere", "Wallet Service <info@jtidrive.com>", "Action needed", html(rich), high},
		{"no sender name", "info@jtidrive.com", "Action needed", html(rich), high},
		{"behind a gateway", "Wallet Service <info@jtidrive.com>", "Action needed",
			html(`<img src="https://cdn.example.net/a.png"><a href="https://nam02.safelinks.protection.outlook.com/?url=https%3A%2F%2Fexample.net%2F">Update</a>`), high},
		// Milder: it could be a plain note, or the link does fit the name.
		{"a plain note with a link", "Wallet Service <info@jtidrive.com>", "Hello", text("See https://example.net/x"), low},
		{"a password form is no plain note", "Wallet Service <info@jtidrive.com>", "Hello",
			html(`<form action="https://example.net/p"><input type="password"></form>`), high},
		{"an image map is no plain note", "Wallet Service <info@jtidrive.com>", "Hello",
			html(`<map><area href="https://example.net/p"></map>`), high},
		{"an attached logo is no plain note", "Wallet Service <info@jtidrive.com>", "Hello",
			html(`<img src="cid:logo"><a href="https://example.net/p">Open</a>`), high},
		{"a link that adds to the sender name", "Ledger <info@jtidrive.com>", "Hello",
			html(strings.ReplaceAll(rich, "login.example.net", "ledger-verify.com")), high},
		{"only role words in the name", "Security <a@account-security-check.com>", "Hello", html(rich), high},
		{"short domain inside another word", "Orders <info@ace.com>", "Your place", html(rich + `<p>Your place</p>`), high},
		{"short domain in markup", "Orders <info@dth.com>", "Hello", html(rich + `<p style="width:1px">Hi</p>`), high},
		{"domain only in a comment or a style", "Orders <info@jtidrive.com>", "Hello",
			html(rich + `<!-- jtidrive --><style>.jtidrive{color:red}</style>`), high},
		// One word of the name is as likely a company's mailbox as a person's.
		{"one word of the name in the address", "Riverside Pottery <pottery@jtidrive.com>", "Hello", html(rich), low},
		{"a company's role as its address", "Invoice Department <invoice@jtidrive.com>", "Hello", html(rich), high},
		{"a first name in the address", "Bob Lee <bob@jtidrive.com>", "Hello", html(rich), low},
		{"a brand that is also a word, in the address", "Ledger <ledger@jtidrive.com>", "Your recovery phrase", html(rich), high},
		{"a brand's product as a full-name address", "Ledger Live <ledgerlive@jtidrive.com>", "Hello", html(rich), high},
		{"a copied mail with one link that fits the name", "Ledger <info@jtidrive.com>", "Hello", html(rich + `<a href="https://ledger.com/privacy">Privacy</a>`), high},
		{"a link fits the name, in xn--", "Bücher <info@jtidrive.com>", "Hello",
			html(strings.ReplaceAll(rich, "login.example.net", "xn--bcher-kva.de")), low},
		{"a link fits the sender name", "Riverside Pottery <shop@jtidrive.com>", "New bowls", html(strings.ReplaceAll(rich, "login.example.net", "riversidepottery.com")), low},

		{"in the name", "JTI Drive <info@jtidrive.com>", "Hi", html(rich), none},
		{"one word of the name", "Northwind Traders <info@northwind-supply.com>", "Hi", html(rich), none},
		{"initials of the name", "Rolling Bay Cycling Club <info@rbcc.org>", "Hi", html(rich), none},
		{"accents in the name", "Café Zoë <info@cafezoe.fr>", "Hi", html(rich), none},
		{"in the subject", "Orders <info@jtidrive.com>", "Your JTIdrive order", html(rich), none},
		{"in the text", "Orders <info@jtidrive.com>", "Hi", html(rich + "<p>JTI Drive Ltd</p>"), none},
		{"in the text, written with spaces", "Orders <info@example-shop.de>", "Hi", html(rich + "<p>Example Shop GmbH</p>"), none},
		{"in the text, with an entity", "Orders <info@example-shop.de>", "Hi", html(rich + "<p>Example&nbsp;Shop</p>"), none},
		{"in the text, across inline tags", "Orders <info@example-shop.de>", "Hi", html(rich + "<p>Example <b>Shop</b></p>"), none},
		{"in the text, as an accented entity", "Orders <info@cafezoe.fr>", "Hi", html(rich + "<p>Caf&eacute; Zo&euml;</p>"), none},
		{"in an image's alt text", "Orders <info@jtidrive.com>", "Hi", html(rich + `<img src="cid:logo" alt="JTI Drive">`), none},
		{"umlaut spelled out in the domain", "Orders <info@mueller-bau.de>", "Hi", html(rich + "<p>Müller Bau GmbH</p>"), none},
		{"sharp s spelled out in the domain", "Orders <info@weissbach.de>", "Hi", html(rich + "<p>Weißbach GmbH</p>"), none},
		{"umlaut in the name, spelled out in the domain", "Jürgen Köhler GmbH <info@koehler-dach.de>", "Hi", html(rich), none},
		{"umlaut in the domain, spelled out in the name", "Mueller Bau <info@müller-bau.de>", "Hi", html(rich), none},
		{"Nordic letters", "Orders <info@soerensen-moebler.dk>", "Hi", html(rich + "<p>Sørensen Møbler</p>"), none},
		{"short domain as a word", "Orders <info@ace.com>", "Hi", html(rich + "<p>ACE Hardware</p>"), none},
		{"short domain with a hyphen", "Orders <info@e-on.de>", "Hi", html(rich + "<p>www.e-on.de</p>"), none},
		{"short domain with a hyphen, written otherwise", "Orders <info@e-on.de>", "Hi", html(rich + "<p>Ihre E.ON Rechnung</p>"), none},
		{"short domain with a hyphen as a link's site", "Orders <info@e-on.de>", "Hi", html(rich + `<a href="https://www.e-on.de/">Shop</a>`), none},
		{"short domain as a link's site", "Orders <info@ace.com>", "Hi", html(rich + `<a href="https://shop.ace.com/">Shop</a>`), none},
		{"in a mailto link", "Orders <info@jtidrive.com>", "Hi", html(rich + `<a href="mailto:help@jtidrive.com">Write to us</a>`), none},
		{"in an address in the text", "Orders <info@jtidrive.com>", "Hi", html(rich + "<p>help@jtidrive.com</p>"), none},
		{"in a link", "Orders <info@jtidrive.com>", "Hi", html(rich + `<a href="https://shop.jtidrive.com/">Shop</a>`), none},
		{"in an image", "Orders <info@jtidrive.com>", "Hi", html(rich + `<img src="https://img.jtidrive.com/a.png">`), none},
		{"in a link to its page on another site", "Orders <info@jtidrive.com>", "Hi", html(rich + `<a href="https://social.example/jtidrive">Follow us</a>`), none},
		{"in a link with no scheme to its page on another site", "Orders <info@jtidrive.com>", "Hi", html(rich + `<a href="//social.example/shop/jti%2Ddrive?x=1">Follow us</a>`), none},
		{"only in a link's query", "Orders <info@jtidrive.com>", "Hi", html(rich + `<a href="https://evil.example/a?from=jtidrive.com">Open</a>`), high},
		{"in the plain text part of two", "Orders <info@jtidrive.com>", "Hi",
			"MIME-Version: 1.0\r\nContent-Type: multipart/alternative; boundary=b\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\nJTI Drive\r\n--b\r\nContent-Type: text/html\r\n\r\n" + rich + "\r\n--b--", none},
		{"international domain in the text", "Orders <info@xn--bcher-kva.de>", "Hi", html(rich + "<p>Bücher GmbH</p>"), none},

		{"a person's own address", "Bob Lee <bob.lee@jtidrive.com>", "Hi", html(rich), none},
		{"a person's initial and surname", "Robert Lee <rlee+work@jtidrive.com>", "Hi", html(rich), none},
		{"free mailbox", "Wallet Service <wallet@gmail.com>", "Hi", html(rich), none},
		{"free mailbox in another country", "Jane <smith1974@yahoo.ca>", "Hi", html(rich), none},
		{"another free mailbox in another country", "Jane <smith1974@aol.co.uk>", "Hi", html(rich), none},
		{"a third", "Jane <smith1974@gmx.fr>", "Hi", html(rich), none},
		{"provider's mailbox", "Jane <smith1974@btinternet.com>", "Hi", html(rich), none},
		{"no link", "Wallet Service <info@jtidrive.com>", "Hi", text("Call me"), none},
		{"only images", "Wallet Service <info@jtidrive.com>", "Hi", html(`<img src="https://cdn.example.net/a.png">`), none},
		{"only a mailto link", "Wallet Service <info@jtidrive.com>", "Hi", html(`<a href="mailto:x@example.net">Write</a>`), none},
		{"name in another alphabet", "Иван Петров <office@jtidrive.com>", "Hi", html(rich), none},
		{"domain in another alphabet", "Wallet Service <info@пример.com>", "Hi", html(rich), none},
		{"domain too short to look for", "Wallet Service <info@ab.com>", "Hi", html(rich), none},
		{"address that can't be read", "Wallet Service <x y>", "Hi", html(rich), none},
	} {
		t.Run(tt.name, func(t *testing.T) {
			m, err := email.Parse([]byte("From: "+tt.from+"\r\nSubject: "+tt.subject+"\r\n"+tt.body+"\r\n"), email.Options{})
			if err != nil {
				t.Fatal(err)
			}
			got := check(senderDomainUnrelated{}, m)
			if tt.want == none {
				if len(got) != 0 {
					t.Errorf("got %+v, want none", got)
				}
				return
			}
			if len(got) != 1 || got[0].Severity != tt.want {
				t.Errorf("got %+v, want one finding of severity %v", got, tt.want)
			}
		})
	}
}

func TestPlainLetters(t *testing.T) {
	for _, tt := range []struct{ in, plain, spelled string }{
		{"Example-Shop 24", "exampleshop24", "exampleshop24"},
		{"Café Zoë", "cafezoe", "cafezoe"},
		{"MÜLLER Größe", "mullergrosse", "muellergroesse"},
		{"Mu\u0308ller A\u030arhus", "mullerarhus", "muelleraarhus"},
		{"Sørensen Ærø Łódź İzmir", "sorensenaerolodzizmir", "soerensenaeroelodzizmir"},
		{"ＰａｙＰａｌ \U0001d400", "paypala", "paypala"},
		{"Acme™ ½ Иван \ufdfa", "acme", "acme"},
	} {
		if p, s := plainLetters(tt.in, false), plainLetters(tt.in, true); p != tt.plain || s != tt.spelled {
			t.Errorf("%q: got %q and %q, want %q and %q", tt.in, p, s, tt.plain, tt.spelled)
		}
	}
}

// TestSenderDomainUnrelatedOnHugeName: a name can be megabytes too, and it is
// compared with the site of every link.
func TestSenderDomainUnrelatedOnHugeName(t *testing.T) {
	m := &email.Message{From: addr(strings.Repeat("ab cd ", 1<<20), "info@jtidrive.com", "jtidrive.com")}
	for i := range 1000 {
		host := fmt.Sprintf("site%d.example", i)
		m.Links = append(m.Links, email.Link{Href: "https://" + host + "/", Host: host, Source: email.SourceHTMLAnchor})
	}
	start := time.Now()
	if got := check(senderDomainUnrelated{}, m); len(got) != 1 {
		t.Errorf("got %d findings, want 1", len(got))
	}
	if d := time.Since(start); d > 10*time.Second { // loose, for CI with -race
		t.Errorf("took %v", d)
	}
}

// TestSenderDomainUnrelatedOnHugeBody: the whole text is searched, and a mail
// can be 25 MB.
func TestSenderDomainUnrelatedOnHugeBody(t *testing.T) {
	for _, unit := range []string{"plain words ", "ünïcödé wörds ", "\ufdfa "} {
		m := &email.Message{From: addr("Wallet Service", "info@jtidrive.com", "jtidrive.com"), HTMLParts: []string{strings.Repeat(unit, 4<<20/len(unit))},
			Links: []email.Link{{Href: "https://example.net/", Host: "example.net", Source: email.SourceHTMLAnchor}}}
		start := time.Now()
		if got := check(senderDomainUnrelated{}, m); len(got) != 1 {
			t.Errorf("%q: got %d findings, want 1", unit, len(got))
		}
		if d := time.Since(start); d > 5*time.Second { // loose, for CI with -race
			t.Errorf("%q: 4 MB took %v", unit, d)
		}
	}
}
