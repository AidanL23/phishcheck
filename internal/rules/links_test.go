package rules

import (
	"context"
	"fmt"
	"math/rand"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"

	pb "github.com/AidanL23/phishcheck/gen/go/phishcheck/v1"
	"github.com/AidanL23/phishcheck/internal/email"
)

const (
	low    = pb.Severity_SEVERITY_LOW
	medium = pb.Severity_SEVERITY_MEDIUM
	high   = pb.Severity_SEVERITY_HIGH
)

// found is the part of a Finding these tables assert exactly.
type found struct {
	Severity pb.Severity
	Evidence string
}

func check(r Rule, m *email.Message) []found {
	var out []found
	for _, f := range r.Check(context.Background(), m) {
		out = append(out, found{f.Severity, f.Evidence})
	}
	return out
}

// TestLinkRules runs one rule against one hand-built Link. A nil want means the
// rule must stay quiet.
func TestLinkRules(t *testing.T) {
	// anchor is a Link as Parse would fill it.
	anchor := func(href, host, text string) email.Link {
		return email.Link{Href: href, Host: host, Text: text, Source: email.SourceHTMLAnchor}
	}
	link := func(href, host string) email.Link { return anchor(href, host, "") }
	one := func(s pb.Severity, evidence string) []found { return []found{{s, evidence}} }

	// wrapped is a Safe Links link around target; via is how evidence names it.
	const gateway = "nam02.safelinks.protection.outlook.com"
	const via = " (via " + gateway + ")"
	wrapped := func(target string) email.Link {
		return link("https://"+gateway+"/?url="+url.QueryEscape(target)+"&data=05", gateway)
	}
	longURL := "http://192.168.1.1/" + strings.Repeat("a", 3000)

	longText := "paypal.com " + strings.Repeat("a", 300)

	tests := []struct {
		name string
		rule Rule
		link email.Link
		want []found
	}{
		{"mismatch", linkTextMismatch{}, anchor("http://evil.net/x", "evil.net", "https://www.paypal.com/"),
			one(high, `text="https://www.paypal.com/" href=http://evil.net/x`)},
		{"mismatch: long text clipped at 200 bytes", linkTextMismatch{}, anchor("http://evil.net/x", "evil.net", longText),
			one(high, `text="`+longText[:200]+`..." href=http://evil.net/x`)},
		{"mismatch: filler as a gap", linkTextMismatch{}, anchor("http://evil.net/x", "evil.net", "paypal.com\u3164Login"),
			one(high, "text=\"paypal.com\u3164Login\" href=http://evil.net/x")},
		{"mismatch: file name is not a domain", linkTextMismatch{}, anchor("http://evil.net/x", "evil.net", "invoice.pdf"), nil},
		{"mismatch: upper-case domain", linkTextMismatch{}, anchor("http://evil.net/x", "evil.net", "PAYPAL.COM"),
			one(high, `text="PAYPAL.COM" href=http://evil.net/x`)},
		// #50: a browser reads "3.9" as 3.0.0.9 in the address bar, but in text
		// it is a number. A four-part address names an IP, and a three-part
		// one whose last part no thousands group has (review of PR #53).
		{"mismatch: decimal numbers are not IPs", linkTextMismatch{}, anchor("http://evil.net/x", "evil.net", "Rated 3.9 - $15.50 an hour, course 2.05, pi 3.14159, R$ 12.500"), nil},
		{"mismatch: three-part version is not an IP", linkTextMismatch{}, anchor("http://evil.net/x", "evil.net", "Release 1.2.3"), nil},
		{"mismatch: thousands groups and dates are not an IP", linkTextMismatch{}, anchor("http://evil.net/x", "evil.net", "R$ 1.234.567 am 01.11.2025"), nil},
		{"mismatch: three-part IP in text", linkTextMismatch{}, anchor("http://evil.net/x", "evil.net", "185.220.26132"),
			one(high, `text="185.220.26132" href=http://evil.net/x`)},
		{"mismatch: three-part IP is the href IP", linkTextMismatch{}, anchor("http://185.220.102.20/x", "185.220.102.20", "185.220.26132"), nil},
		{"mismatch: dotted-quad IP in text", linkTextMismatch{}, anchor("http://evil.net/x", "evil.net", "185.220.101.4"),
			one(high, `text="185.220.101.4" href=http://evil.net/x`)},
		{"mismatch: four-part hex IP in text", linkTextMismatch{}, anchor("http://evil.net/x", "evil.net", "0xb9.0xdc.0x65.04"),
			one(high, `text="0xb9.0xdc.0x65.04" href=http://evil.net/x`)},
		{"mismatch: text IP is the href IP", linkTextMismatch{}, anchor("http://185.220.101.4/x", "185.220.101.4", "185.220.101.4"), nil},
		{"mismatch: safe links, text names the real destination", linkTextMismatch{},
			anchor("https://nam02.safelinks.protection.outlook.com/?url=https%3A%2F%2Fwww.paypal.com%2Flogin&data=05",
				"nam02.safelinks.protection.outlook.com", "https://www.paypal.com/login"), nil},
		{"mismatch: clicktime, text names the real destination", linkTextMismatch{},
			anchor("https://clicktime.symantec.com/15abc?u=http%3A%2F%2Fwww.pyramidci.com",
				"clicktime.symantec.com", "www.pyramidci.com"), nil},
		{"mismatch: text shows the gateway's own address", linkTextMismatch{},
			anchor("https://nam02.safelinks.protection.outlook.com/?url=https%3A%2F%2Fexample.com%2F",
				"nam02.safelinks.protection.outlook.com", "https://nam02.safelinks.protection.outlook.com/?url=x"), nil},
		{"mismatch: clicktime wraps a different site than the text names", linkTextMismatch{},
			anchor("https://clicktime.symantec.com/15abc?u=http%3A%2F%2Fevil.net%2Fx",
				"clicktime.symantec.com", "https://www.paypal.com/"),
			one(high, `text="https://www.paypal.com/" href=https://clicktime.symantec.com/15abc?u=http%3A%2F%2Fevil.net%2Fx (unwrapped: http://evil.net/x)`)},
		{"mismatch: proofpoint, text names the real destination", linkTextMismatch{},
			anchor("https://urldefense.com/v3/__https://www.paypal.com/login__;!!abc!def$", "urldefense.com", "www.paypal.com"), nil},
		{"mismatch: proofpoint wraps a different site than the text names", linkTextMismatch{},
			anchor("https://urldefense.proofpoint.com/v2/url?u=http-3A__evil.net_x&d=a", "urldefense.proofpoint.com", "www.paypal.com"),
			one(high, `text="www.paypal.com" href=https://urldefense.proofpoint.com/v2/url?u=http-3A__evil.net_x&d=a (unwrapped: http://evil.net/x)`)},
		{"mismatch: proofpoint target that two readers disagree on stays flagged", linkTextMismatch{},
			anchor("https://urldefense.com/v3/__http://paypal.com%2F@evil.net/__;!!abc!def$", "urldefense.com", "www.paypal.com"),
			one(high, `text="www.paypal.com" href=https://urldefense.com/v3/__http://paypal.com%2F@evil.net/__;!!abc!def$`)},
		{"mismatch: fake gateway host is not unwrapped", linkTextMismatch{},
			anchor("https://safelinks.protection.outlook.com.evil.net/?url=https%3A%2F%2Fwww.paypal.com%2F",
				"safelinks.protection.outlook.com.evil.net", "https://www.paypal.com/"),
			one(high, `text="https://www.paypal.com/" href=https://safelinks.protection.outlook.com.evil.net/?url=https%3A%2F%2Fwww.paypal.com%2F`)},

		{"ip: dotted", urlIPHost{}, link("http://192.168.1.1/a", "192.168.1.1"), one(high, "http://192.168.1.1/a")},
		{"ip: bracketed IPv6", urlIPHost{}, link("http://[2001:db8::1]/a", "2001:db8::1"), one(high, "http://[2001:db8::1]/a")},
		{"ip: decimal", urlIPHost{}, link("http://3232235777/", "3232235777"),
			one(high, "http://3232235777/ (browsers read host 3232235777 as 192.168.1.1)")},
		{"ip: hex", urlIPHost{}, link("http://0xC0A80101/", "0xc0a80101"),
			one(high, "http://0xC0A80101/ (browsers read host 0xc0a80101 as 192.168.1.1)")},
		{"ip: octal", urlIPHost{}, link("http://0300.0250.1.1/", "0300.0250.1.1"),
			one(high, "http://0300.0250.1.1/ (browsers read host 0300.0250.1.1 as 192.168.1.1)")},
		{"ip: short form", urlIPHost{}, link("http://192.168.257/", "192.168.257"),
			one(high, "http://192.168.257/ (browsers read host 192.168.257 as 192.168.1.1)")},
		{"ip: part over 255", urlIPHost{}, link("http://256.1.1.1/", "256.1.1.1"), nil},
		{"ip: name", urlIPHost{}, link("http://example.com/", "example.com"), nil},

		{"credentials", urlCredentialsInURL{}, link("http://paypal.com@evil.net/", "evil.net"),
			one(medium, `http://paypal.com@evil.net/ (before @: "paypal.com", real host: evil.net)`)},
		{"credentials: tab before @", urlCredentialsInURL{}, link("http://paypal.com\t@evil.net/", "evil.net"),
			one(medium, "http://paypal.com\t@evil.net/ (before @: \"paypal.com\", real host: evil.net)")},
		{"credentials: bracketed username", urlCredentialsInURL{}, link("https://[tag]@bit.ly/abc", "bit.ly"),
			one(medium, `https://[tag]@bit.ly/abc (before @: "[tag]", real host: bit.ly)`)},
		{"credentials: @ after a backslash is path", urlCredentialsInURL{}, link(`http://evil.net\@paypal.com/`, "evil.net"), nil},
		{"credentials: empty username", urlCredentialsInURL{}, link("http://@evil.net/", "evil.net"), nil},

		{"punycode", urlPunycode{}, link("http://xn--pypal-4ve.com/", "xn--pypal-4ve.com"),
			one(medium, "xn--pypal-4ve.com (decodes to pаypal.com, spelled \"p\\u0430ypal.com\")")},
		{"punycode: raw Unicode host", urlPunycode{}, link("http://pаypal.com/", "pаypal.com"),
			one(medium, "xn--pypal-4ve.com (decodes to pаypal.com, spelled \"p\\u0430ypal.com\")")},
		{"punycode: invalid", urlPunycode{}, link("http://xn--a-.com/", "xn--a-.com"),
			one(medium, "xn--a-.com (not valid punycode)")},
		{"punycode: plain host", urlPunycode{}, link("http://paypal.com/", "paypal.com"), nil},

		{"lookalike", urlLookalikeDomain{}, link("http://paypa1.com/", "paypa1.com"), one(high, "paypa1.com ~ paypal.com")},
		{"lookalike: brand's own domain", urlLookalikeDomain{}, link("http://paypal.com/", "paypal.com"), nil},
		{"lookalike: short brand", urlLookalikeDomain{}, link("http://ubs.com/", "ubs.com"), nil},
		{"lookalike: one letter from crypto.com", urlLookalikeDomain{}, link("http://cryptos.com/", "cryptos.com"), nil},
		{"lookalike: ledger", urlLookalikeDomain{}, link("http://leyger.com/", "leyger.com"), one(high, "leyger.com ~ ledger.com")},
		{"lookalike: mercado pago squat", urlLookalikeDomain{}, link("http://mercadopago.co/", "mercadopago.co"),
			one(high, "mercadopago.co ~ mercadopago.com")},
		{"lookalike: Cyrillic o in crypto.com", urlLookalikeDomain{}, link("http://crypt\u043e.com/", "crypt\u043e.com"),
			one(high, "xn--crypt-nye.com (decodes to crypt\u043e.com, spelled \"crypt\\u043e.com\") ~ crypto.com")},
		{"lookalike: two letters from another alphabet", urlLookalikeDomain{}, link("http://p\u0430yp\u0430l.com/", "p\u0430yp\u0430l.com"),
			one(high, "xn--pypl-53dc.com (decodes to p\u0430yp\u0430l.com, spelled \"p\\u0430yp\\u0430l.com\") ~ paypal.com")},
		{"lookalike: mercado pago's other country", urlLookalikeDomain{}, link("http://www.mercadopago.com.ar/", "www.mercadopago.com.ar"), nil},
		// A label with no Latin letter folds too: all Cyrillic, it draws as
		// apple.com. A real Cyrillic name or TLD doesn't (review of PR #53).
		{"lookalike: all Cyrillic", urlLookalikeDomain{}, link("http://\u0430\u0440\u0440\u04cf\u0435.com/", "\u0430\u0440\u0440\u04cf\u0435.com"),
			one(high, "xn--80ak6aa92e.com (decodes to \u0430\u0440\u0440\u04cf\u0435.com, spelled \"\\u0430\\u0440\\u0440\\u04cf\\u0435.com\") ~ apple.com")},
		{"lookalike: all Cyrillic under .рф", urlLookalikeDomain{}, link("http://\u0430\u0440\u0440\u04cf\u0435.\u0440\u0444/", "\u0430\u0440\u0440\u04cf\u0435.\u0440\u0444"), nil},
		{"lookalike: Cyrillic word", urlLookalikeDomain{}, link("http://\u0441\u043e\u0441\u043e.com/", "\u0441\u043e\u0441\u043e.com"), nil},

		{"brand", urlBrandInUnrelatedDomain{}, link("http://paypal-secure.net/", "paypal-secure.net"),
			one(medium, "paypal-secure.net (brand: paypal, registered domain: paypal-secure.net)")},
		{"brand: ups.com", urlBrandInUnrelatedDomain{}, link("http://ups.com/", "ups.com"), nil},
		{"brand: startups.com", urlBrandInUnrelatedDomain{}, link("http://startups.com/", "startups.com"), nil},
		{"brand: country site", urlBrandInUnrelatedDomain{}, link("http://amazon.co.uk/", "amazon.co.uk"), nil},
		{"brand: brand's own TLD", urlBrandInUnrelatedDomain{}, link("https://share.google/abc", "share.google"), nil},
		{"brand: unknown TLD named after a brand", urlBrandInUnrelatedDomain{}, link("http://login.paypal/", "login.paypal"),
			one(medium, "login.paypal (brand: paypal, registered domain: login.paypal)")},
		{"brand: crypto.com as a subdomain", urlBrandInUnrelatedDomain{}, link("http://crypto.com.evil.net/", "crypto.com.evil.net"),
			one(medium, "crypto.com.evil.net (brand: crypto.com, registered domain: evil.net)")},
		{"brand: crypto.com with a hyphen", urlBrandInUnrelatedDomain{}, link("http://crypto-com.net/", "crypto-com.net"),
			one(medium, "crypto-com.net (brand: crypto.com, registered domain: crypto-com.net)")},
		{"brand: crypto.com itself", urlBrandInUnrelatedDomain{}, link("http://www.crypto.com/", "www.crypto.com"), nil},
		{"brand: ends in crypto.com", urlBrandInUnrelatedDomain{}, link("http://my-crypto.com/", "my-crypto.com"), nil},
		{"brand: ends in crypto.com with a root dot", urlBrandInUnrelatedDomain{}, link("http://my-crypto.com./", "my-crypto.com."), nil},
		{"brand: crypto on a com.br domain", urlBrandInUnrelatedDomain{}, link("http://www.crypto.com.br/", "www.crypto.com.br"), nil},
		{"brand: ends in crypto.com, under another domain", urlBrandInUnrelatedDomain{},
			link("http://learn-crypto.com.pages.dev/", "learn-crypto.com.pages.dev"), nil},
		{"brand: the word crypto", urlBrandInUnrelatedDomain{}, link("http://crypto.example.com/", "crypto.example.com"), nil},
		{"brand: crypto.com before a hyphen", urlBrandInUnrelatedDomain{}, link("http://secure-crypto.com-login.net/", "secure-crypto.com-login.net"),
			one(medium, "secure-crypto.com-login.net (brand: crypto.com, registered domain: com-login.net)")},
		{"brand: crypto.com before the attacker's own domain", urlBrandInUnrelatedDomain{},
			link("http://secure-crypto.com.login-verify.net/", "secure-crypto.com.login-verify.net"),
			one(medium, "secure-crypto.com.login-verify.net (brand: crypto.com, registered domain: login-verify.net)")},
		{"brand: correios", urlBrandInUnrelatedDomain{}, link("http://rastreio.correios-encomendas.com/", "rastreio.correios-encomendas.com"),
			one(medium, "rastreio.correios-encomendas.com (brand: correios, registered domain: correios-encomendas.com)")},
		{"brand: correios itself", urlBrandInUnrelatedDomain{}, link("https://rastreamento.correios.com.br/", "rastreamento.correios.com.br"), nil},
		{"brand: detran", urlBrandInUnrelatedDomain{}, link("http://detran-sp.regularize.com/", "detran-sp.regularize.com"),
			one(medium, "detran-sp.regularize.com (brand: detran, registered domain: regularize.com)")},
		{"brand: detran itself", urlBrandInUnrelatedDomain{}, link("https://www.detran.sp.gov.br/", "www.detran.sp.gov.br"), nil},
		{"brand: detran under another gov.br domain", urlBrandInUnrelatedDomain{}, link("http://detran.cnhregular.gov.br/", "detran.cnhregular.gov.br"),
			one(medium, "detran.cnhregular.gov.br (brand: detran, registered domain: cnhregular.gov.br)")},
		{"brand: bradesco's own TLD", urlBrandInUnrelatedDomain{}, link("https://banco.bradesco/", "banco.bradesco"), nil},

		{"shortener", urlShortener{}, link("https://www.bit.ly/abc", "www.bit.ly"), one(low, "https://www.bit.ly/abc")},
		{"shortener: other host", urlShortener{}, link("https://example.com/abc", "example.com"), nil},

		// Safe Links and ClickTime: each rule judges where the click ends up,
		// and the evidence names the gateway it went through.
		{"wrapped: ip", urlIPHost{}, wrapped("http://192.168.1.1/a"), one(high, "http://192.168.1.1/a"+via)},
		{"wrapped: obfuscated ip", urlIPHost{}, wrapped("http://3232235777/"),
			one(high, "http://3232235777/ (browsers read host 3232235777 as 192.168.1.1)"+via)},
		{"wrapped: long destination keeps the gateway in view", urlIPHost{}, wrapped(longURL),
			one(high, longURL[:1024]+"...[1995 more bytes]"+via)},
		{"wrapped: clicktime", urlIPHost{},
			link("https://clicktime.symantec.com/15abc?u=http%3A%2F%2F192.168.1.1%2F", "clicktime.symantec.com"),
			one(high, "http://192.168.1.1/ (via clicktime.symantec.com)")},
		{"wrapped: proofpoint v2 lookalike", urlLookalikeDomain{},
			link("https://urldefense.proofpoint.com/v2/url?u=http-3A__paypa1.com_login&d=a", "urldefense.proofpoint.com"),
			one(high, "paypa1.com ~ paypal.com (via urldefense.proofpoint.com)")},
		{"wrapped: proofpoint v3 ip", urlIPHost{},
			link("https://urldefense.com/v3/__http://192.168.1.1/__;!!abc!def$", "urldefense.com"),
			one(high, "http://192.168.1.1/ (via urldefense.com)")},
		{"wrapped: credentials", urlCredentialsInURL{}, wrapped("http://paypal.com@evil.net/"),
			one(medium, `http://paypal.com@evil.net/ (before @: "paypal.com", real host: evil.net)`+via)},
		{"wrapped: username on the wrapper itself still counts", urlCredentialsInURL{},
			link("https://paypal.com@"+gateway+"/?url=https%3A%2F%2Fexample.com%2F", gateway),
			one(medium, `https://paypal.com@`+gateway+`/?url=https%3A%2F%2Fexample.com%2F (before @: "paypal.com", real host: `+gateway+`)`)},
		{"wrapped: punycode", urlPunycode{}, wrapped("http://xn--pypal-4ve.com/"),
			one(medium, "xn--pypal-4ve.com (decodes to pаypal.com, spelled \"p\\u0430ypal.com\")"+via)},
		{"wrapped: lookalike", urlLookalikeDomain{}, wrapped("http://paypa1.com/login"),
			one(high, "paypa1.com ~ paypal.com"+via)},
		{"wrapped: fullwidth lookalike", urlLookalikeDomain{}, wrapped("http://ｐａｙｐａ１.com/"),
			one(high, "paypa1.com ~ paypal.com"+via)},
		{"wrapped: brand in unrelated domain", urlBrandInUnrelatedDomain{}, wrapped("http://paypal.com.verify-login.net/"),
			one(medium, "paypal.com.verify-login.net (brand: paypal, registered domain: verify-login.net)"+via)},
		{"wrapped: shortener", urlShortener{}, wrapped("https://bit.ly/abc"), one(low, "https://bit.ly/abc"+via)},
		// A wrapper with no usable destination is judged as written.
		{"wrapped: repeated url parameter is not trusted", urlIPHost{},
			link("https://"+gateway+"/?url=http%3A%2F%2F192.168.1.1%2F&url=http%3A%2F%2F192.168.1.2%2F", gateway), nil},
		{"wrapped: fake gateway host is judged itself", urlBrandInUnrelatedDomain{},
			link("https://paypal.safelinks.protection.outlook.com.evil.net/?url=https%3A%2F%2Fexample.com%2F",
				"paypal.safelinks.protection.outlook.com.evil.net"),
			one(medium, "paypal.safelinks.protection.outlook.com.evil.net (brand: paypal, registered domain: evil.net)")},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := check(tc.rule, &email.Message{Links: []email.Link{tc.link}})
			if !slices.Equal(got, tc.want) {
				t.Errorf("got  %q\nwant %q", got, tc.want)
			}
		})
	}
}

// TestLinkTextSenderSite covers the #52 exception: a link to the sender's own
// DMARC-verified domain, whose text names another site, is LOW unless the
// text names a listed brand. Every case is HIGH without the exception.
func TestLinkTextSenderSite(t *testing.T) {
	if !ownedByAnyBrand("paypal.com") {
		t.Fatal(`these cases assume brands.go lists paypal.com`)
	}
	const tracker = "https://click.acmeshop.com/t/1"
	tracked := func(text string) email.Link {
		return email.Link{Href: tracker, Host: "click.acmeshop.com", Text: text, Source: email.SourceHTMLAnchor}
	}
	safeLinks := "https://nam02.safelinks.protection.outlook.com/?url=" + url.QueryEscape(tracker) + "&data=05"
	evidence := func(text string) string { return `text="` + text + `" href=` + tracker }
	sender := addr("Shop", "news@mail.acmeshop.com", "acmeshop.com")
	pass := []email.AuthResult{{AuthservID: "mx.example.com", DMARC: "pass", DMARCFrom: "mail.acmeshop.com", Trusted: true}}

	tests := []struct {
		name string
		from *email.Address
		auth []email.AuthResult
		link email.Link
		want pb.Severity
	}{
		{"own tracker, related site", sender, pass, tracked("acmerewards.com"), low},
		{"own tracker, two related sites", sender, pass, tracked("acmerewards.com and cardbank.net"), low},
		{"wrapped, destination is own site", sender, pass,
			email.Link{Href: safeLinks, Host: "nam02.safelinks.protection.outlook.com", Text: "acmerewards.com", Source: email.SourceHTMLAnchor},
			low},
		{"no Authentication-Results", sender, nil, tracked("acmerewards.com"), high},
		{"brand spelled all in Cyrillic", sender, pass, tracked("\u0440\u0430\u0443\u0440\u0430\u04cf.com"), high},
		{"untrusted dmarc=pass", sender, []email.AuthResult{{AuthservID: "mx.evil.net", DMARC: "pass", DMARCFrom: "mail.acmeshop.com"}}, tracked("acmerewards.com"), high},
		// The pass must be for this From: a message can carry two, and DMARC
		// may have judged the other one (review).
		{"pass for another From domain", sender, []email.AuthResult{{DMARC: "pass", DMARCFrom: "evil.net", Trusted: true}}, tracked("acmerewards.com"), high},
		{"pass without header.from", sender, []email.AuthResult{{DMARC: "pass", Trusted: true}}, tracked("acmerewards.com"), high},
		{"trusted dmarc=fail", sender, []email.AuthResult{{DMARC: "fail", DMARCFrom: "mail.acmeshop.com", Trusted: true}}, tracked("acmerewards.com"), high},
		{"no From", nil, pass, tracked("acmerewards.com"), high},
		{"From domain unknown", addr("", "news@[192.0.2.1]", ""), pass, tracked("acmerewards.com"), high},
		{"link goes to another site", addr("", "news@other.com", "other.com"), pass, tracked("acmerewards.com"), high},
		{"brand's own domain", sender, pass, tracked("paypal.com"), high},
		{"one edit from a brand", sender, pass, tracked("paypa1.com"), high},
		{"brand in lookalike letters", sender, pass, tracked("p\u0430yp\u0430l.com"), high},
		{"brand name in the host", sender, pass, tracked("paypal-secure.net"), high},
		{"brand after a related site", sender, pass, tracked("acmerewards.com or paypal.com"), high},
		// Review of PR #53: punycode is the form claimedSite returns, and a
		// brand's other domain is the brand's own mail.
		{"brand lookalike in punycode", sender, pass, tracked("xn--pypal-4ve.com"), high},
		{"brand's other domain, from the brand", addr("DHL", "news@dhl.de", "dhl.de"),
			[]email.AuthResult{{DMARC: "pass", DMARCFrom: "dhl.de", Trusted: true}},
			email.Link{Href: "https://click.dhl.de/t", Host: "click.dhl.de", Text: "dhl.com", Source: email.SourceHTMLAnchor}, low},
		{"another brand, from a brand", addr("DHL", "news@dhl.de", "dhl.de"),
			[]email.AuthResult{{DMARC: "pass", DMARCFrom: "dhl.de", Trusted: true}},
			email.Link{Href: "https://click.dhl.de/t", Host: "click.dhl.de", Text: "paypal.com", Source: email.SourceHTMLAnchor}, high},
		// Third review: Postfix filters each write a header under one
		// authserv-id, so a trusted header without a DMARC result beside the
		// pass doesn't cancel it, but any other DMARC result does. Only the
		// topmost trusted header can pass: below a DKIM-only one, the pass
		// may be the sender's own, written as Gmail's (review of PR #53).
		{"trusted dkim-only header below the pass", sender,
			[]email.AuthResult{pass[0], {SPF: "pass", DKIM: "pass", Trusted: true}}, tracked("acmerewards.com"), low},
		{"pass below a trusted dkim-only header", sender,
			[]email.AuthResult{{SPF: "pass", DKIM: "pass", Trusted: true}, pass[0]}, tracked("acmerewards.com"), high},
		{"pass below an untrusted header", sender,
			[]email.AuthResult{{AuthservID: "mx.evil.net", DMARC: "fail"}, pass[0]}, tracked("acmerewards.com"), low},
		{"trusted dmarc=fail beside the pass", sender,
			[]email.AuthResult{{DMARC: "fail", DMARCFrom: "mail.acmeshop.com", Trusted: true}, pass[0]}, tracked("acmerewards.com"), high},
		// One header can judge two From headers: a fail for the other one
		// counts against the pass (review of PR #53).
		{"trusted pass and fail in one header", sender,
			[]email.AuthResult{email.ParseAuthResults("mx.example.com; dmarc=pass header.from=mail.acmeshop.com; dmarc=fail header.from=paypal.com", "mx.example.com")},
			tracked("acmerewards.com"), high},
		// Words naming the link's own site, hidden with CSS, don't use up the
		// cap on words checked, so the brand after them is still seen.
		{"brand after many own-site words", sender, pass,
			email.Link{Href: "https://click.acmeshop.com/t/2", Host: "click.acmeshop.com", Source: email.SourceHTMLAnchor,
				Text: strings.Repeat("a.acmeshop.com b.acmeshop.com ", maxTextDomains) + "www.paypal.com"}, high},
		// Other sites past the cap are High, so they can't push a brand out
		// of reach either (review of PR #53).
		{"brand split anywhere, on the sender's own link", sender, pass,
			email.Link{Href: "https://click.acmeshop.com/t/2", Host: "click.acmeshop.com", Source: email.SourceHTMLAnchor,
				Text: "www.pay pal.com", Glued: "www.paypal.com"}, high},
		// Each site counts once toward the cap: a filler reads the text
		// twice, and repeats are no wall of sites (review of PR #53).
		{"other sites up to the cap, with a filler", sender, pass,
			email.Link{Href: "https://click.acmeshop.com/t/2", Host: "click.acmeshop.com", Source: email.SourceHTMLAnchor,
				Text: strings.Repeat("site0.example.net ", 3*maxTextDomains) + otherSites(maxTextDomains) + "\u3164"}, low},
		{"brand after the cap of other sites", sender, pass,
			email.Link{Href: "https://click.acmeshop.com/t/2", Host: "click.acmeshop.com", Source: email.SourceHTMLAnchor,
				Text: otherSites(maxTextDomains) + " www.paypal.com"}, high},
		{"other sites up to the cap", sender, pass,
			email.Link{Href: "https://click.acmeshop.com/t/2", Host: "click.acmeshop.com", Source: email.SourceHTMLAnchor,
				Text: otherSites(maxTextDomains)}, low},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m := &email.Message{From: tc.from, AuthResults: tc.auth, Links: []email.Link{tc.link}}
			got := linkTextMismatch{}.Check(context.Background(), m)
			if len(got) != 1 || got[0].Severity != tc.want {
				t.Fatalf("got %+v, want one finding of severity %v", got, tc.want)
			}
			// Only the severity changes: the evidence is the same either way.
			if tc.link.Href == tracker && got[0].Evidence != evidence(tc.link.Text) {
				t.Errorf("evidence %q, want %q", got[0].Evidence, evidence(tc.link.Text))
			}
		})
	}
}

// TestLinkTextJoinedAtBlockTags: text split across block tags reads spaced,
// but CSS can draw the blocks on one line, so the joined reading still fires
// when it names a listed brand (review of #50). Joined, an honest
// "month.</div><div>Read" names month.read, so other domains don't count.
func TestLinkTextJoinedAtBlockTags(t *testing.T) {
	const inline = `<div style="display:inline">`
	for _, tt := range []struct {
		name, from, auth, body string
		want                   []found
	}{
		{"brand split across inline divs", "a@evil.net", "",
			`<a href="https://evil.net/x">` + inline + `www.paypal</div>` + inline + `.com</div></a>`,
			[]found{{high, `text="www.paypal.com" href=https://evil.net/x`}}},
		{"brand split across table cells", "a@evil.net", "",
			`<a href="https://evil.net/x"><table><tr><td>paypal</td><td>.com/login</td></tr></table></a>`,
			[]found{{high, `text="paypal.com/login" href=https://evil.net/x`}}},
		{"brand split on the sender's own verified site", "a@acmeshop.com", "mx.example.com; dmarc=pass header.from=acmeshop.com",
			`<a href="https://click.acmeshop.com/x">` + inline + `www.paypal</div>` + inline + `.com</div></a>`,
			[]found{{high, `text="www.paypal.com" href=https://click.acmeshop.com/x`}}},
		// Review of PR #53: another site in the spaced reading would make it
		// LOW, so the joined reading is checked for a brand too.
		{"brand split after another site, on the sender's own verified site", "a@acmeshop.com", "mx.example.com; dmarc=pass header.from=acmeshop.com",
			`<a href="https://click.acmeshop.com/x">acmerewards.com ` + inline + `www.paypal</div>` + inline + `.com</div></a>`,
			[]found{{high, `text="acmerewards.com www.paypal.com" href=https://click.acmeshop.com/x`}}},
		{"sentences across divs", "a@example.org", "",
			`<a href="https://example.org/x"><div>this month.</div><div>Read more</div></a>`, nil},
		// Joined only where a block starts with a dot or hyphen or ends with
		// a hyphen, any domain counts, as on main; sentences stay apart, so
		// "shipped." and "UPS" don't make shipped.ups (review of PR #53).
		{"other domain split across divs", "a@evil.net", "",
			`<a href="https://evil.net/x">` + inline + `www.acmebank</div>` + inline + `.com</div></a>`,
			[]found{{high, `text="www.acmebank.com" href=https://evil.net/x`}}},
		// Whitespace between cells or blocks is no text: cells draw touching.
		{"brand split across cells with a newline", "a@evil.net", "",
			"<a href=\"https://evil.net/x\"><table><tr><td>paypal</td>\n  <td>.com</td></tr></table></a>",
			[]found{{high, `text="paypal.com" href=https://evil.net/x`}}},
		{"domain split after its dot", "a@evil.net", "",
			`<a href="https://evil.net/x">www.acmebank.<div style="display:inline">com</div></a>`,
			[]found{{high, `text="www.acmebank.com" href=https://evil.net/x`}}},
		// Main's fully joined reading counts for a brand's own domain or a
		// lookalike of one, wherever the split is (review of PR #53).
		{"brand split inside a label", "a@evil.net", "",
			`<a href="https://evil.net/t">www.payp<div style="display:inline">al.c</div><div style="display:inline">om</div></a>`,
			[]found{{high, `text="www.paypal.com" href=https://evil.net/t`}}},
		{"lookalike split inside a label", "a@evil.net", "",
			`<a href="https://evil.net/t"><table><tr><td>payp</td><td>a1.com</td></tr></table></a>`,
			[]found{{high, `text="paypa1.com" href=https://evil.net/t`}}},
		{"sentence, then a brand's name as a TLD", "a@example.org", "",
			`<a href="https://example.org/x"><div>Pay with PayPal.</div><div>Secure</div></a>`, nil},
		// Any domain split inside a label, with nothing typed between, as
		// main caught; a word before a domain stays apart, where main read
		// visitexample.com (review of PR #53).
		{"domain split inside a label", "a@evil.net", "",
			`<a href="https://evil.example.net/x">` + inline + `www.irs.g</div>` + inline + `ov/refund</div></a>`,
			[]found{{high, `text="www.irs.gov/refund" href=https://evil.example.net/x`}}},
		// A sentence's dot isn't a domain's: the address after it is
		// still seen (review of PR #53).
		{"sentence, then an address split across cells", "a@evil.net", "",
			"<a href=\"https://evil.example.net/x\"><table><tr><td>Mutual.</td>\n<td>185.</td><td>220.101.4</td></tr></table></a>",
			[]found{{high, `text="Mutual. 185.220.101.4" href=https://evil.example.net/x`}}},
		// Cells draw touching whatever whitespace the source has, so a
		// brand split there is a brand on a verified sender's own link too.
		{"brand split across cells with a newline, on the sender's own verified site", "a@acmeshop.com", "mx.example.com; dmarc=pass header.from=acmeshop.com",
			"<a href=\"https://click.acmeshop.com/x\"><table><tr><td>payp</td>\n<td>al.com</td></tr></table></a>",
			[]found{{high, `text="paypal.com" href=https://click.acmeshop.com/x`}}},
		{"sentence ending in a number, then an address split in cells", "a@evil.net", "",
			"<a href=\"https://evil.example.net/x\"><table><tr><td>Rated 3.</td>\n<td>18</td><td>5.220.101</td><td>.4</td></tr></table></a>",
			[]found{{high, `text="Rated 3. 18 5.220.101.4" href=https://evil.example.net/x`}}},
		{"capitalized label alone, then the rest after its dot", "a@evil.net", "",
			`<a href="https://paypal.com/x"><div>Log in at</div> <div>Secure-paypal.</div><div>com</div></a>`,
			[]found{{high, `text="Log in at Secure-paypal.com" href=https://paypal.com/x`}}},
		// Main's reading, with the source's whitespace, still counts: a
		// brand after a line break, split across lines (review of PR #53).
		{"brand split after another domain's line, on the sender's own verified site", "a@acmeshop.com", "mx.example.com; dmarc=pass header.from=acmeshop.com",
			"<a href=\"https://click.acmeshop.com/x\">acmerewards.com<br>\np<br>\u0410YP<br>Al.co<br>m</a>",
			[]found{{high, "text=\"acmerewards.com p\u0410YPAl.com\" href=https://click.acmeshop.com/x"}}},
		{"address split before its last number, then a word", "a@evil.net", "",
			"<a href=\"https://evil.example.net/x\"><div>185.220.101.</div>\n<div>4</div>\n<div>com</div></a>",
			[]found{{high, `text="185.220.101.4 com" href=https://evil.example.net/x`}}},
		// Joining only "al.c" and "om" would read al.com, which neither
		// drawing shows: the words cut before them join too (review of
		// PR #53).
		{"the link's own domain cut twice", "a@evil.net", "",
			`<a href="https://paypal.com/x"><div>payp</div><div>al.c</div><div>om</div></a>`, nil},
		{"the link's own domain cut inside its TLD", "a@evil.net", "",
			`<a href="https://paypal.com/x"><div>paypal.c</div><div>o</div><div>m</div></a>`, nil},
		{"another domain cut at its start and in its last label", "a@evil.net", "",
			`<a href="https://evil.example.net/x"><div>po</div><div>rtal.acme-corp.c</div><div>om</div></a>`,
			[]found{{high, `text="portal.acme-corp.com" href=https://evil.example.net/x`}}},
		// A block styled inline draws inline, so the letter split off
		// joins the domain (review of PR #53).
		{"first letter split off in inline-styled divs", "a@evil.net", "",
			`<a href="https://potify.com/x"><div style="display:inline">s</div><div style="display:inline">potify.com</div></a>`,
			[]found{{high, `text="spotify.com" href=https://potify.com/x`}}},
		{"a word, then the link's own domain", "a@example.com", "",
			`<a href="https://example.com/x"><div>Visit</div><div>example.com</div></a>`, nil},
		// A lone word before a split domain may be a word of its own, so
		// the domain read from after it counts for a brand too, as main
		// caught (review of PR #53).
		{"a word, then a brand split in its TLD, on the sender's own verified site", "a@acmeshop.com", "mx.example.com; dmarc=pass header.from=acmeshop.com",
			`<a href="https://click.acmeshop.com/x"><div>Visit</div><div>paypal.c</div><div>om</div></a>`,
			[]found{{high, `text="paypal.com" href=https://click.acmeshop.com/x`}}},
		{"two words, then a brand split in its TLD, on the sender's own verified site", "a@acmeshop.com", "mx.example.com; dmarc=pass header.from=acmeshop.com",
			`<a href="https://click.acmeshop.com/x"><div>Click</div><div>here</div><div>paypal.c</div><div>om</div></a>`,
			[]found{{high, `text="paypal.com" href=https://click.acmeshop.com/x`}}},
		{"a word, then a brand cut twice, on the sender's own verified site", "a@acmeshop.com", "mx.example.com; dmarc=pass header.from=acmeshop.com",
			`<a href="https://click.acmeshop.com/x"><div>Visit</div><div>payp</div><div>al.c</div><div>om</div></a>`,
			[]found{{high, `text="paypal.com" href=https://click.acmeshop.com/x`}}},
		{"a word, then a brand split in its TLD", "a@evil.net", "",
			`<a href="https://evil.net/x"><div>Visit</div><div>paypal.c</div><div>om</div></a>`,
			[]found{{high, `text="paypal.com" href=https://evil.net/x`}}},
		// When the joined word is the link's own domain, the words before
		// were its start: "aypal.com" is no lookalike here.
		{"the link's own domain cut at its first letter", "a@evil.net", "",
			`<a href="https://paypal.com/x"><div>p</div><div>aypal.c</div><div>om</div></a>`, nil},
		{"a word, then the link's own domain cut at its first letter", "a@paypal.com", "mx.example.com; dmarc=pass header.from=paypal.com",
			`<a href="https://paypal.com/x"><div>Visit</div><div>p</div><div>aypal.c</div><div>om</div></a>`,
			[]found{{low, `text="Visitpaypal.com" href=https://paypal.com/x`}}},
		{"the link's own domain cut at its first letter, on the sender's own verified site", "a@paypal.com", "mx.example.com; dmarc=pass header.from=paypal.com",
			`<a href="https://click.paypal.com/x"><table><tr><td>p</td><td>aypal.co</td><td>m</td></tr></table></a>`,
			[]found{{low, `text="p aypal.co m" href=https://click.paypal.com/x`}}},
		{"a word, then another domain split in its TLD, on the sender's own verified site", "a@acmeshop.com", "mx.example.com; dmarc=pass header.from=acmeshop.com",
			`<a href="https://click.acmeshop.com/x"><div>Visit</div><div>acme-bank.c</div><div>om</div></a>`,
			[]found{{low, `text="Visitacme-bank.com" href=https://click.acmeshop.com/x`}}},
		{"the link's own domain, then a word", "a@example.com", "",
			`<a href="https://example.com/x"><div>example.com</div><div>Shop</div></a>`, nil},
		{"address split after its dot", "a@evil.net", "",
			`<a href="https://evil.net/x"><table><tr><td>185.220.</td><td>101.4</td></tr></table></a>`,
			[]found{{high, `text="185.220.101.4" href=https://evil.net/x`}}},
		{"sentence, then a one-word capitalized one", "a@example.org", "",
			`<a href="https://example.org/x"><div>after your 30s.</div><div>How?</div></a>`, nil},
		{"sentence, then one that starts in lowercase", "a@example.org", "",
			`<a href="https://example.org/x"><p>Valable 48 heures.</p><p>se connecter</p></a>`, nil},
		{"sentence, then a brand with its own TLD", "a@example.org", "",
			`<a href="https://example.org/x"><div>Your order has shipped.</div><div>UPS tracking number</div></a>`, nil},
		{"sentence, then Microsoft", "a@example.org", "",
			`<a href="https://example.org/x"><p>Read more.</p><p>Microsoft Teams</p></a>`, nil},
		// Padding of glued sentences can't hide a brand behind the cap:
		// past 20 other sites the glued reading counts as a brand, as main
		// flagged it (review of PR #53).
		{"brand after 20 glued sentences", "a@evil.net", "",
			`<a href="https://evil.net/x">` + gluedPad(20) + `<div>www.paypal.</div><div>COM</div></a>`,
			[]found{{high, "text=" + quoteClip(gluedText(20)+"www.paypal.COM") + " href=https://evil.net/x"}}},
		{"21 glued sentences", "a@evil.net", "",
			`<a href="https://evil.net/x">` + gluedPad(21) + `</a>`,
			[]found{{high, "text=" + quoteClip(gluedText(21)) + " href=https://evil.net/x"}}},
		{"20 glued sentences", "a@evil.net", "",
			`<a href="https://evil.net/x">` + gluedPad(20) + `</a>`, nil},
		{"a partner in 21 cells, on the sender's own verified site", "a@acmeshop.com", "mx.example.com; dmarc=pass header.from=acmeshop.com",
			`<a href="https://click.acmeshop.com/x"><div>this month.</div><div>Read more</div><table><tr>` + strings.Repeat("<td>partner.org </td>", 21) + `</tr></table></a>`,
			[]found{{low, "text=" + quoteClip("this month. Read more"+strings.Repeat(" partner.org", 21)) + " href=https://click.acmeshop.com/x"}}},
		// A lookalike of the link's own site is no lure: "Step 1" glued to
		// paypal.com on a link to paypal.com. The brand's own domain glued
		// from pieces still is, on a link to pal.com (review of PR #53).
		{"a cell glued onto the link's own domain", "a@example.org", "",
			"<a href=\"https://www.paypal.com/x\"><table><tr><td>Step 1</td>\n<td>paypal.com</td></tr></table></a>", nil},
		{"a cell glued onto the link's own domain, touching", "a@example.org", "",
			`<a href="https://www.paypal.com/x"><table><tr><td>Step 1</td><td>paypal.com</td></tr></table></a>`, nil},
		{"a lookalike of the link's own domain split across cells", "a@example.org", "",
			`<a href="https://www.paypal.com/x"><table><tr><td>pa</td><td>ypa1.com</td></tr></table></a>`,
			[]found{{high, `text="paypa1.com" href=https://www.paypal.com/x`}}},
		{"a brand glued from cells, on a link to its tail", "a@example.org", "",
			`<a href="https://pal.com/x"><table><tr><td>pay</td><td>pal.com</td></tr></table></a>`,
			[]found{{high, `text="paypal.com" href=https://pal.com/x`}}},
		{"brand in Cyrillic split across cells, on the sender's own verified site", "a@acmeshop.com", "mx.example.com; dmarc=pass header.from=acmeshop.com",
			"<a href=\"https://click.acmeshop.com/x\"><table><tr><td>\u0440\u0430\u0443\u0440</td><td>\u0430\u04cf.com</td></tr></table></a>",
			[]found{{high, "text=\"\u0440\u0430\u0443\u0440\u0430\u04cf.com\" href=https://click.acmeshop.com/x"}}},
		{"spaced reading fires first", "a@evil.net", "",
			`<a href="https://evil.net/x"><div>acmebank.com</div><div>paypal</div><div>.com</div></a>`,
			[]found{{high, `text="acmebank.com paypal .com" href=https://evil.net/x`}}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			headers := "From: " + tt.from + "\n"
			if tt.auth != "" {
				headers += "Authentication-Results: " + tt.auth + "\n"
			}
			raw := headers + "Content-Type: text/html; charset=utf-8\n\n" + tt.body
			m, err := email.Parse([]byte(raw), email.Options{TrustedAuthserv: "mx.example.com"})
			if err != nil {
				t.Fatal(err)
			}
			if got := check(linkTextMismatch{}, m); !slices.Equal(got, tt.want) {
				t.Errorf("got  %q\nwant %q", got, tt.want)
			}
		})
	}
}

// gluedPad returns n blocks that read as sentences, "sitea.</div><div>Com
// now", but glued as n other sites, and gluedText that glued reading.
func gluedPad(n int) string {
	var b strings.Builder
	for i := range n {
		fmt.Fprintf(&b, "<div>site%c.</div><div>Com now</div>", 'a'+i)
	}
	return b.String()
}

func gluedText(n int) string {
	var b strings.Builder
	for i := range n {
		fmt.Fprintf(&b, "site%c.Com now", 'a'+i)
	}
	return b.String()
}

// TestAttachmentRules runs all three attachment rules against one Attachment.
func TestAttachmentRules(t *testing.T) {
	const ctype = "application/octet-stream"
	pe := []byte("MZ\x90\x00")
	ole := []byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1}
	ev := func(quoted string) string { return quoted + " (" + ctype + ")" }

	tests := []struct {
		name                   string
		filename               string
		magic                  []byte
		risky, double, content []found
	}{
		{"traversal path reduced to x.exe", `..\..\x.exe`, pe,
			[]found{{high, ev(`"..\\..\\x.exe"`)}}, nil, nil},
		{"double extension", "invoice.pdf.exe", pe,
			[]found{{high, ev(`"invoice.pdf.exe"`)}}, []found{{high, ev(`"invoice.pdf.exe"`)}}, nil},
		{"spaces, trailing dot, upper case", "Invoice.PDF   .EXE.", nil,
			[]found{{high, ev(`"Invoice.PDF   .EXE."`)}}, []found{{high, ev(`"Invoice.PDF   .EXE."`)}}, nil},
		{"zipped PDF is not a double extension", "report.pdf.zip", []byte("PK\x03\x04"),
			[]found{{high, ev(`"report.pdf.zip"`)}}, nil, nil},
		{"html is medium", "form.html", nil, []found{{medium, ev(`"form.html"`)}}, nil, nil},
		{"htm is medium", "form.htm", nil, []found{{medium, ev(`"form.htm"`)}}, nil, nil},
		{"one is medium", "notes.one", nil, []found{{medium, ev(`"notes.one"`)}}, nil, nil},
		{"password-protected docx", "plan.docx", ole, nil, nil, nil},
		{"no extension", "README", pe, nil, nil, nil},
		{"disguised executable is high", "invoice.pdf", pe, nil, nil,
			[]found{{high, ev(`"invoice.pdf"`) + ", content starts with MZ (Windows executable)"}}},
		{"executable under unlisted extension", "photo.jpg", []byte("\x7fELF"), nil, nil,
			[]found{{high, ev(`"photo.jpg"`) + `, content starts with \x7fELF (Linux executable)`}}},
		{"other mismatch is medium", "invoice.pdf", []byte("PK\x03\x04"), nil, nil,
			[]found{{medium, ev(`"invoice.pdf"`) + `, content starts with PK\x03\x04 (ZIP archive or Office 2007+ file)`}}},
		{"zip under unlisted extension", "book.epub", []byte("PK\x03\x04"), nil, nil, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m := &email.Message{Attachments: []email.Attachment{{Filename: tc.filename, ContentType: ctype, Magic: tc.magic}}}
			for _, c := range []struct {
				rule Rule
				want []found
			}{
				{attachmentRiskyType{}, tc.risky},
				{attachmentDoubleExtension{}, tc.double},
				{attachmentContentMismatch{}, tc.content},
			} {
				if got := check(c.rule, m); !slices.Equal(got, c.want) {
					t.Errorf("%s\ngot  %q\nwant %q", c.rule.ID(), got, c.want)
				}
			}
		})
	}
}

// TestRiskyTypeSeverities pins every extension in the §4.3 table.
func TestRiskyTypeSeverities(t *testing.T) {
	want := map[pb.Severity]string{
		high:   ".exe .scr .js .vbs .bat .cmd .ps1 .lnk .iso .img .zip .rar .7z .docm .xlsm .pptm",
		medium: ".html .htm .one",
	}
	n := 0
	for sev, exts := range want {
		for _, ext := range strings.Fields(exts) {
			n++
			if riskyTypes[ext] != sev {
				t.Errorf("%s: severity %v, want %v", ext, riskyTypes[ext], sev)
			}
		}
	}
	if len(riskyTypes) != n {
		t.Errorf("riskyTypes has %d entries, want %d", len(riskyTypes), n)
	}
}

// TestDomainWordsMatchesRegexp: domainWords replaced a regexp that was too slow
// to read a padded anchor to its end (review of PR #53). It must find exactly
// what the regexp found, on random text from letters and digits in several
// scripts, hyphens, dots, separators, a combining mark and invalid UTF-8.
func TestDomainWordsMatchesRegexp(t *testing.T) {
	re := regexp.MustCompile(`(?:[\p{L}\p{N}-]+\.)+[\p{L}\p{N}-]+`)
	pieces := []string{"a", "b", "é", "а", "1", "٣", "Ⅻ", "-", ".", ".", ".", " ", "/", "@", ":", "\u0301", "\u3164", "\xff", "ab", "com"}
	r := rand.New(rand.NewSource(53))
	for i := range 200000 {
		var b strings.Builder
		for range r.Intn(12) {
			b.WriteString(pieces[r.Intn(len(pieces))])
		}
		s := b.String()
		got := slices.Collect(domainWords(s))
		if want := re.FindAllString(s, -1); !slices.Equal(got, want) {
			t.Fatalf("case %d: domainWords(%q) = %q, regexp finds %q", i, s, got, want)
		}
	}
	// Stopping early stops the scan.
	for w := range domainWords("a.b c.d e.f") {
		if w != "a.b" {
			t.Fatalf("got %q after breaking", w)
		}
		break
	}
}

// TestClaimedSiteSkipsShortIPs: claimedSite parses an IP only with three dots
// (review of PR #53). That is the same as before only if every other word
// ipHost accepts (decimal, hex or octal parts) is still rejected.
func TestClaimedSiteSkipsShortIPs(t *testing.T) {
	pieces := []string{"0", "1", "9", "25", "255", "4294967295", "0x", "0X", "ff", "b9", "07", ".", "."}
	r := rand.New(rand.NewSource(50))
	accepted := 0
	for range 300000 {
		var b strings.Builder
		for range r.Intn(9) + 1 {
			b.WriteString(pieces[r.Intn(len(pieces))])
		}
		w := b.String()
		trimmed := strings.TrimSuffix(w, ".")
		dots := strings.Count(trimmed, ".")
		last := trimmed[strings.LastIndexByte(trimmed, '.')+1:]
		if _, isIP := ipHost(w); !isIP || dots == 3 || dots == 2 && len(last) >= 5 {
			continue
		}
		accepted++
		if site, ok := claimedSite(w); ok {
			t.Fatalf("claimedSite(%q) = %q, but a number that isn't four parts, or three with a long last one, must not count", w, site)
		}
	}
	if accepted < 1000 {
		t.Fatalf("only %d IP-shaped words tried", accepted)
	}
}

// otherSites returns n distinct domains, none a listed brand's.
func otherSites(n int) string {
	var out []string
	for i := range n {
		out = append(out, fmt.Sprintf("site%d.example.net", i))
	}
	return strings.Join(out, " ")
}
