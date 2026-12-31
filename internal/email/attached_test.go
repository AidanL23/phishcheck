package email

import (
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
)

const authLine = "Authentication-Results: mx.example.com; dmarc=pass header.from=evil.example.net\r\n"

const innerMail = authLine +
	"From: Bank <a@evil.example.net>\r\nTo: v@example.com\r\nSubject: inner\r\n\r\nhttps://evil.example.net/x\r\n"

// wrap builds an email with one part per entry of parts, each given with its
// own headers.
func wrap(boundary string, parts ...string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "From: Sam <sam@example.com>\r\nTo: soc@example.com\r\nSubject: outer\r\n"+
		"MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=%s\r\n\r\n", boundary)
	fmt.Fprintf(&b, "--%s\r\nContent-Type: text/plain\r\n\r\nplease check\r\n", boundary)
	for _, p := range parts {
		fmt.Fprintf(&b, "--%s\r\n%s\r\n", boundary, p)
	}
	fmt.Fprintf(&b, "--%s--\r\n", boundary)
	return b.String()
}

func rfc822(mail string) string { return "Content-Type: message/rfc822\r\n\r\n" + mail }

func file(ctype, name, content string) string {
	return fmt.Sprintf("Content-Type: %s\r\nContent-Disposition: attachment; filename=%q\r\n"+
		"Content-Transfer-Encoding: base64\r\n\r\n%s", ctype, name, base64.StdEncoding.EncodeToString([]byte(content)))
}

func TestParseAttachedEmail(t *testing.T) {
	const oleHeader = "\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1"
	manyParts := wrap("many", strings.Split(strings.Repeat("Content-Type: text/plain\r\n\r\nx|", 501), "|")[:501]...)

	for _, tt := range []struct {
		name, raw string
		attached  bool   // the attached email was parsed
		skipped   string // substring of AttachedSkipped; "" means it is empty
		nested    string // the same for the attached email's own AttachedSkipped
	}{
		{"none", wrap("b"), false, "", ""},
		{"an ordinary attachment", wrap("b", file("application/pdf", "a.pdf", "%PDF-1.7")), false, "", ""},
		{"message/rfc822", wrap("b", rfc822(innerMail)), true, "", ""},
		{"base64 with a filename", wrap("b", file("message/rfc822", "x.eml", innerMail)), true, "", ""},
		{"an .eml sent as a plain file", wrap("b", file("application/octet-stream", "Invoice.EML", innerMail)), true, "", ""},
		{"the whole body", strings.Replace(innerMail, "Subject: inner\r\n", "Subject: outer\r\nContent-Type: message/rfc822\r\n", 1) + innerMail, true, "", ""},
		{"nested", wrap("b", rfc822(wrap("c", rfc822(innerMail)))), true, "", "inside the attached one"},
		{"blank lines first", wrap("b", rfc822("\r\n \r\n"+innerMail)), true, "", ""},
		{"a byte order mark first", wrap("b", rfc822("\ufeff"+strings.TrimPrefix(innerMail, authLine))), true, "", ""},
		{"a digest", strings.Replace(wrap("b", "\r\n"+innerMail), "multipart/mixed", "multipart/digest", 1), true, "", ""},
		{"a container named .eml", strings.Replace(wrap("b", rfc822(innerMail)), "boundary=b", "boundary=b; name=x.eml", 1), true, "", ""},
		{"a boundary on the attached email", wrap("b", strings.Replace(rfc822(innerMail), "rfc822", "rfc822; boundary=zz", 1)), true, "", ""},
		{"a boundary on a plain file", wrap("b", strings.Replace(file("application/octet-stream", "x.eml", innerMail), "octet-stream", "octet-stream; boundary=zz", 1)), true, "", ""},
		{"an .msg beside it", wrap("b", rfc822(innerMail), file("application/octet-stream", "x.msg", oleHeader), file("application/vnd.ms-outlook", "y", oleHeader)), true, "2 Outlook .msg files", ""},
		{"several", wrap("b", rfc822(innerMail), rfc822(innerMail)), false, "2 attached emails", ""},
		{"an Outlook .msg", wrap("b", file("application/vnd.ms-outlook", "x.msg", oleHeader+"rest")), false, ".msg", ""},
		{"not an email", wrap("b", file("message/rfc822", "x.eml", "<html>hi</html>")), false, "not an email", ""},
		{"empty", wrap("b", file("message/rfc822", "x.eml", "")), false, "not an email", ""},
		{"too many parts", wrap("b", rfc822(manyParts)), false, "more than 500 parts", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			m, err := Parse([]byte(tt.raw), Options{TrustedAuthserv: "mx.example.com"})
			if err != nil {
				t.Fatal(err)
			}
			if m.Subject != "outer" {
				t.Errorf("Subject = %q, want the outer email's", m.Subject)
			}
			if (m.Attached != nil) != tt.attached {
				t.Fatalf("Attached = %+v, want one: %v (skipped: %q)", m.Attached, tt.attached, m.AttachedSkipped)
			}
			checkSkipped(t, m.AttachedSkipped, tt.skipped)
			if m.Attached != nil {
				if m.Attached.From == nil {
					t.Error("the attached email's From was not read")
				}
				checkSkipped(t, m.Attached.AttachedSkipped, tt.nested)
				if m.Attached.Attached != nil {
					t.Error("a second level was parsed")
				}
			}
		})
	}
}

func checkSkipped(t *testing.T, got, want string) {
	t.Helper()
	if (got == "") != (want == "") || !strings.Contains(got, want) {
		t.Errorf("AttachedSkipped = %q, want %q in it", got, want)
	}
}

// The sender may have written the attached email's headers, so its dmarc=pass
// is no proof, even in the name of the trusted server.
func TestParseAttachedEmailProvesNoPass(t *testing.T) {
	m, err := Parse([]byte(wrap("b", rfc822(innerMail))), Options{TrustedAuthserv: "mx.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	in := m.Attached
	if in == nil || in.Subject != "inner" || in.From.Address != "a@evil.example.net" || len(in.Links) != 1 {
		t.Fatalf("Attached = %+v", in)
	}
	if len(in.AuthResults) != 1 || !in.AuthResults[0].Trusted || !in.AuthResults[0].PassUnproven {
		t.Errorf("AuthResults = %+v, want one from the trusted server, its pass unproven", in.AuthResults)
	}
}

// enmime looks for parts in anything with a boundary, and an attachment then
// had no content to check. A type cut to "multipart" still holds parts.
func TestStrayBoundary(t *testing.T) {
	m, err := Parse([]byte(wrap("b", strings.Replace(file("application/pdf", "a.pdf", "MZ program"), "/pdf", "/pdf; boundary=zz", 1))), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Attachments) != 1 || string(m.Attachments[0].Magic) != "MZ progr" {
		t.Errorf("Attachments = %+v, want one starting with MZ", m.Attachments)
	}
	inner := "Content-Type: multipart; boundary=zz\r\n\r\n--zz\r\nContent-Type: text/html\r\n\r\n<a href=http://evil.example.net>x</a>\r\n--zz--"
	if m, err = Parse([]byte(wrap("b", inner)), Options{}); err != nil || len(m.Links) != 1 {
		t.Errorf("a part of type \"multipart\": %d links, %v", len(m.Links), err)
	}
}

func TestParseRejectsOtherFiles(t *testing.T) {
	for _, tt := range []struct{ name, raw, want string }{
		{"Outlook .msg", "\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1\x00\x00From: a@b.com\n", "Outlook .msg"},
		{"web page", "<!DOCTYPE html>\n<html><head>\n<meta http-equiv=\"Content-Type\" content=\"text/html\">\n" +
			"<style>\na:hover { color: red }\n</style></head>\n\n<body>Subject: hi</body></html>\n", "not an email"},
		{"PDF", "%PDF-1.7\n%\xE2\xE3\xCF\xD3\n1 0 obj\n<< /Type: /Catalog >>\n", "not an email"},
		{"zip", "PK\x03\x04\x14\x00\x06\x00:\x08\x00\n\n", "not an email"},
		{"text", "Dear Sam,\nnote: call me\n\nFrom: here on\n", "not an email"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Parse([]byte(tt.raw), Options{})
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("err = %v, want %q in it", err, tt.want)
			}
		})
	}
	m, err := Parse([]byte("\r\n\nFrom: a@b.com\nSubject: x\n\nbody"), Options{})
	if err != nil || m.From == nil || m.Subject != "x" {
		t.Errorf("headers after blank lines: %+v, %v", m, err)
	}
	// Odd but real: one usual header is enough, however it is written.
	for _, raw := range []string{"subject : x\n\nbody", "X-A: b\r\n folded\r\nFROM: a@b.com\r\n\r\nbody", "\ufeffX: y\nTo: a@b.com"} {
		if _, err := Parse([]byte(raw), Options{}); err != nil {
			t.Errorf("Parse(%q): %v", raw, err)
		}
	}
}
