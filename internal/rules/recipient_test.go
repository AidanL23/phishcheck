package rules

import (
	"strings"
	"testing"

	pb "github.com/AidanL23/phishcheck/gen/go/phishcheck/v1"
	"github.com/AidanL23/phishcheck/internal/email"
)

// severityOf parses a mail with these headers and body and returns the
// severity of r's only finding on it, or UNSPECIFIED if it has none.
func severityOf(t *testing.T, r Rule, headers, body string) pb.Severity {
	t.Helper()
	m, err := email.Parse([]byte(headers+"\r\nContent-Type: text/html; charset=utf-8\r\n\r\n"+body+"\r\n"), email.Options{TrustedAuthserv: "mx.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	got := check(r, m)
	switch len(got) {
	case 0:
		return pb.Severity_SEVERITY_UNSPECIFIED
	case 1:
		return got[0].Severity
	}
	t.Fatalf("got %d findings, want at most one: %+v", len(got), got)
	return 0
}

// TestSenderWithoutDomain: a sender with no real address is enough alone when
// the mail also has a link that leaves the reader's own company (#71).
func TestSenderWithoutDomain(t *testing.T) {
	const none = pb.Severity_SEVERITY_UNSPECIFIED // no finding
	const link = `<a href="https://login.evil.net/x">Open</a>`
	const to = "\r\nTo: bob@contoso.com"
	for _, tt := range []struct {
		name, headers, body string
		noTLD, unreadable   pb.Severity
	}{
		{"no top-level domain", "From: Visa <x@promo7017>" + to, link, high, none},
		{"empty address", "From: Blast <>" + to, link, none, high},
		{"commas in the domain", "From: ADAC <noreply@theskimm,com>" + to, link, none, high},
		{"a name only", `From: "Sirius XM"` + to, link, none, high},
		{"a form instead of a link", "From: Visa <x@promo7017>" + to, `<form action="https://evil.net/p"></form>`, high, none},
		{"a link behind a gateway", "From: Visa <x@promo7017>" + to,
			`<a href="https://nam02.safelinks.protection.outlook.com/?url=https%3A%2F%2Fevil.net%2F">Open</a>`, high, none},
		{"one link to the reader's company, one elsewhere", "From: Alerts <root@web01>" + to, `<a href="https://contoso.com/">Us</a>` + link, high, none},

		{"the link's site added in Cc", "From: Alerts <root@web01>" + to + "\r\nCc: x@evil.net", link, high, none},

		{"a page in an S3 bucket", "From: Visa <x@promo7017>" + to, `<a href="https://s3.amazonaws.com/bkt/login.html">Open</a>`, high, none},
		{"a page at the reader's own free provider", "From: Visa <x@promo7017>\r\nTo: bob@free.fr", `<a href="http://login-visa.free.fr/">Open</a>`, high, none},
		{"two plain addresses", "From: ann@acme.com, bob@acme.com\r\nSender: ann@acme.com" + to, link, none, none},
		{"two plain addresses, the last a trusted one", "From: x@evil.net, service@paypal.com" + to, link, none, high},
		{"no From header", "To: bob@contoso.com", link, none, high},
		{"no From header and no link", "To: bob@contoso.com", "hi", none, none},

		// Office machines have no real domain either.
		{"a copier's scan", "From: Scanner <scan@mfp-2floor>" + to, "2 pages", low, none},
		{"a server's alert with an intranet link", "From: root <root@backup1>" + to, `<a href="http://backup1.contoso.local/jobs/42">Job</a>`, low, none},
		{"a server's alert with a bare host", "From: root <root@backup1>" + to, `<a href="http://backup1/jobs/42">Job</a>`, low, none},
		{"a server's alert with an IP address", "From: root <root@backup1>" + to, `<a href="http://192.168.1.5/">Job</a>`, low, none},
		{"a server's alert with a link to the reader's company", "From: root <root@backup1>" + to, `<a href="https://grafana.contoso.com/d/1">Graph</a>`, low, none},
		{"a server's alert to an Exchange address", "From: root <root@backup1>\r\nTo: Ann </O=CONTOSO/OU=X/CN=ANN>", `<a href="https://grafana.contoso.com/d/1">Graph</a>`, low, none},
		{"a server's alert with a link a gateway rewrote", "From: root <root@backup1>" + to, `<a href="https://protect-us.mimecast.com/s/abc">Graph</a>`, low, none},
		{"only an image", "From: Visa <x@promo7017>" + to, `<img src="https://evil.net/a.png">`, low, none},
		{"an unreadable sender with no link", "From: Mail Delivery System", "Undeliverable", none, none},
		// Outlook writes a colleague's address this way in a saved mail.
		{"an Exchange address", `From: "Bob Lee" </O=CONTOSO/OU=EXCHANGE/CN=RECIPIENTS/CN=BLEE>` + to, link, none, none},
		{"a normal sender", "From: Bob <bob@acme.com>" + to, link, none, none},
		{"an IP address as the domain", "From: Bob <bob@[192.0.2.1]>" + to, link, none, none},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := severityOf(t, senderNoTLD{}, tt.headers, tt.body); got != tt.noTLD {
				t.Errorf("SENDER_DOMAIN_NO_TLD: got %v, want %v", got, tt.noTLD)
			}
			if got := severityOf(t, senderUnreadable{}, tt.headers, tt.body); got != tt.unreadable {
				t.Errorf("SENDER_ADDRESS_UNREADABLE: got %v, want %v", got, tt.unreadable)
			}
		})
	}
	// A Reply-To with no top-level domain stays LOW beside the link.
	if got := severityOf(t, senderNoTLD{}, "From: Bob <bob@acme.com>\r\nReply-To: x@promo7017"+to, link); got != low {
		t.Errorf("Reply-To: got %v, want %v", got, low)
	}
}

// TestNoRecipient: Bcc is how clubs write to their members, so a mail that
// shows no recipient gets 10 points, never enough alone (#71).
func TestNoRecipient(t *testing.T) {
	const none = pb.Severity_SEVERITY_UNSPECIFIED // no finding
	for _, tt := range []struct {
		name, headers string
		want          pb.Severity
	}{
		{"no To", "From: a@acme.com", medium},
		{"empty To", "From: a@acme.com\r\nTo: ", medium},
		{"undisclosed recipients", "From: a@acme.com\r\nTo: undisclosed-recipients:;", medium},
		{"an empty address", "From: a@acme.com\r\nTo: Recipients <>", medium},
		{"a template left unfilled", "From: a@acme.com\r\nTo: [to]", medium},
		{"To", "From: a@acme.com\r\nTo: Bob <bob@example.com>", none},
		{"only Cc", "From: a@acme.com\r\nTo: undisclosed-recipients:;\r\nCc: bob@example.com", none},
		{"a group", "From: a@acme.com\r\nTo: Friends: bob@example.com, ann@example.com;", none},
		{"a broken list", "From: a@acme.com\r\nTo: Bob bob@example.com <<", none},
		{"only a quoted address", "From: a@acme.com\r\nTo: \"b@x.com\"", none},
		{"a local user", "From: a@acme.com\r\nTo: root", none},
		{"an Exchange address", "From: a@acme.com\r\nTo: Ann Bell </O=CONTOSO/OU=EXCHANGE/CN=RECIPIENTS/CN=ABELL>", none},
		{"an encoded address", "From: a@acme.com\r\nTo: =?utf-8?B?" + "Ym9iQGV4YW1wbGUuY29t" + "?=", none},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := severityOf(t, noRecipient{}, tt.headers, "hi"); got != tt.want {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
}

// TestInternalMail: colleagues rarely name their company, so mail from one
// address of a company to another gets the milder SENDER_DOMAIN_UNRELATED, but
// only when DMARC proves the sender.
func TestInternalMail(t *testing.T) {
	const body = `<img src="https://cdn.example.net/a.png"><p>Please fill in the survey.</p><a href="https://forms.example.net/x">Survey</a>`
	const from = "\r\nFrom: IT Helpdesk <it@contoso.com>\r\n"
	const pass = "Authentication-Results: mx.example.com; spf=pass smtp.mailfrom=contoso.com; dmarc=pass header.from=contoso.com"
	for _, tt := range []struct {
		name, headers string
		want          pb.Severity
	}{
		{"to a colleague", pass + from + "To: bob@contoso.com", low},
		{"to a colleague on a subdomain", pass + from + "To: Bob <Bob@UK.Contoso.com>", low},
		{"to a colleague's Exchange address", pass + from + "To: Ann </O=CONTOSO/OU=X/CN=ANN>", low},
		{"to two colleagues", pass + from + "To: ann@contoso.com\r\nCc: bob@contoso.com", low},
		// The sender could add a made-up colleague to any mail.
		{"to a colleague and someone else", pass + from + "To: ann@example.net\r\nCc: bob@contoso.com", high},
		{"a colleague only in a recipient's name", pass + from + "To: \"bob@contoso.com\" <ann@example.net>", high},
		{"to someone else", pass + from + "To: bob@example.net", high},
		// Phishing sent in Bcc is often addressed to the sender itself.
		{"to itself", pass + from + "To: IT Helpdesk <IT@contoso.com>", high},
		{"to no one", pass + from + "To: undisclosed-recipients:;", high},
		{"a forged sender", strings.ReplaceAll(pass, "=pass", "=fail") + from + "To: bob@contoso.com", high},
		{"no DMARC result", "Authentication-Results: mx.example.com; dkim=none; dmarc=none header.from=contoso.com" + from + "To: bob@contoso.com", high},
		{"an untrusted pass", strings.ReplaceAll(pass, "mx.example.com", "mx.evil.net") + from + "To: bob@contoso.com", high},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := severityOf(t, senderDomainUnrelated{}, tt.headers, body); got != tt.want {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
}
