package email

import (
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"
)

// net/mail doesn't validate what an encoded-word decodes to: /w== is the
// single byte 0xff, so without the end-of-Parse clean-up Name would be "\xff".
func TestParseDecodedNameInvalidUTF8(t *testing.T) {
	raw := "From: =?UTF-8?B?/w==?= <a@b.com>\r\nSubject: x\r\n\r\nbody\r\n"
	m, err := Parse([]byte(raw), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if m.From == nil {
		t.Fatal("From is nil")
	}
	if !utf8.ValidString(m.From.Name) {
		t.Errorf("From.Name is invalid UTF-8: %q", m.From.Name)
	}
}

// TestParseDecodesQuotedName: an encoded-word inside quotes is decoded, as mail
// clients do, in From and Reply-To. Otherwise the name rules see only base64.
func TestParseDecodesQuotedName(t *testing.T) {
	raw := "From: \"=?UTF-8?B?UGF5UGFs?=\" <a@b.com>\r\n" +
		"Reply-To: \"=?UTF-8?Q?Smith=2C_John?=\" <c@d.com>\r\n\r\nbody\r\n"
	m, err := Parse([]byte(raw), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if m.From.Name != "PayPal" {
		t.Errorf("From.Name = %q, want PayPal", m.From.Name)
	}
	// The comma comes from decoding, so it must not split the address list.
	if len(m.ReplyTo) != 1 || m.ReplyTo[0].Name != "Smith, John" {
		t.Errorf("ReplyTo = %+v, want one address named Smith, John", m.ReplyTo)
	}
}

// TestParseDecodesNameOnce: a name encoded twice keeps its inner encoding, as a
// mail client shows it. Decoded again it would read "PayPalx", hiding the brand.
func TestParseDecodesNameOnce(t *testing.T) {
	const twice = "=?UTF-8?Q?PayPal=3D=3Futf-8=3Fq=3Fx=3F=3D?="
	for _, tt := range []struct{ name, from, want string }{
		{"unquoted", twice, "PayPal=?utf-8?q?x?="},
		{"quoted", `"` + twice + `"`, "PayPal=?utf-8?q?x?="},
		{"comment with a quote", `Team (") ` + twice, "Team PayPal=?utf-8?q?x?="},
		{"quoted, then unquoted", `"=?UTF-8?B?UGF5UGFs?=" =?UTF-8?Q?_Support?=`, "PayPal Support"},
		{"unquoted, then quoted", `=?UTF-8?B?UGF5UGFs?= "=?UTF-8?Q?_Support?="`, "PayPal Support"},
		{"encoded part inside a word", "Conseil Sant=?UTF-8?B?w6k=?=", "Conseil Santé"},
		{"escaped quote inside quotes", `"=?UTF-8?B?UGF5UGFs?= \"Support\""`, `PayPal "Support"`},
		// A bad word after a good one must not undo the good one.
		{"unknown charset after a good word", "=?UTF-8?B?UGF5UGFs?= =?bogus?Q?x?=", "PayPal"},
		{"quoted unknown charset after a good word", `=?UTF-8?B?UGF5UGFs?= "=?bogus?Q?x?="`, "PayPal =?bogus?Q?x?="},
		{"character split across words", "=?UTF-8?B?Q2Fmww==?= =?UTF-8?Q?=A9_Nord?=", "Café Nord"},
		{"plain", "Jane Doe", "Jane Doe"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			m, err := Parse([]byte("From: "+tt.from+" <a@b.com>\r\nReply-To: x@y.com, "+tt.from+" <a@b.com>\r\n\r\nbody\r\n"), Options{})
			if err != nil {
				t.Fatal(err)
			}
			if m.From.Name != tt.want {
				t.Errorf("From.Name = %q, want %q", m.From.Name, tt.want)
			}
			if len(m.ReplyTo) != 2 || m.ReplyTo[1].Name != tt.want {
				t.Errorf("ReplyTo = %+v, want a second address named %q", m.ReplyTo, tt.want)
			}
		})
	}
}

// TestParseKeepsQuotedLocalPart: only names are decoded, never the address.
func TestParseKeepsQuotedLocalPart(t *testing.T) {
	m, err := Parse([]byte("From: \"=?UTF-8?B?UGF5UGFs?=\" <\"=?x?=\"@b.com>\r\n\r\nbody\r\n"), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if m.From.Name != "PayPal" || m.From.Address != "=?x?=@b.com" {
		t.Errorf("From = %+v, want PayPal and =?x?=@b.com", m.From)
	}
}

// enmime adds "Plain Text from HTML" to every HTML-only email; that is a
// normal message, not a parse problem, so it must not reach ParseErrors.
func TestParseSkipsPlainTextFromHTML(t *testing.T) {
	raw := "From: a@b.com\r\nSubject: x\r\nMIME-Version: 1.0\r\n" +
		"Content-Type: text/html; charset=utf-8\r\n\r\n<p>hi</p>\r\n"
	m, err := Parse([]byte(raw), Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range m.ParseErrors {
		if strings.Contains(e, "Plain Text from HTML") {
			t.Errorf("unexpected ParseError: %s", e)
		}
	}
}

func TestDedupe(t *testing.T) {
	got := dedupe([]string{"a", "b", "a", "c", "b"})
	want := []string{"a", "b", "c"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("dedupe = %q, want %q", got, want)
	}
}
