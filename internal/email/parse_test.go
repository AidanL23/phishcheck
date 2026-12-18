package email

import (
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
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

// TestParseNameReadings: Name decodes every encoded-word, StdName only those
// net/mail accepts. The name rules check both.
func TestParseNameReadings(t *testing.T) {
	for _, tt := range []struct{ name, from, want, std string }{
		{"plain", "Jane Doe", "Jane Doe", "Jane Doe"},
		{"encoded", "=?UTF-8?B?UGF5UGFs?=", "PayPal", "PayPal"},
		{"character split across words", "=?UTF-8?B?Q2Fmww==?= =?UTF-8?Q?=A9_Nord?=", "Café Nord", "Café Nord"},
		{"quoted", `"=?UTF-8?B?UGF5UGFs?="`, "PayPal", "=?UTF-8?B?UGF5UGFs?="},
		{"unquoted, then quoted", `=?UTF-8?B?UGF5UGFs?= "=?UTF-8?Q?Support?="`, "PayPal Support", "PayPal =?UTF-8?Q?Support?="},
		{"encoded part inside a word", "Conseil Sant=?UTF-8?B?w6k=?=", "Conseil Santé", "Conseil Sant=?UTF-8?B?w6k=?="},
		{"encoded twice", "=?UTF-8?Q?PayPal=3D=3Futf-8=3Fq=3Fx=3F=3D?=", "PayPalx", "PayPal=?utf-8?q?x?="},
		{"unknown charset after a good word", "=?UTF-8?B?UGF5UGFs?= =?bogus?Q?x?=", "PayPal", "PayPal"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			m, err := Parse([]byte("From: "+tt.from+" <a@b.com>\r\nReply-To: x@y.com, "+tt.from+" <a@b.com>\r\n\r\nbody\r\n"), Options{})
			if err != nil {
				t.Fatal(err)
			}
			if m.From.Name != tt.want || m.From.StdName != tt.std {
				t.Errorf("From = %q and %q, want %q and %q", m.From.Name, m.From.StdName, tt.want, tt.std)
			}
			if len(m.ReplyTo) != 2 || m.ReplyTo[1].Name != tt.want {
				t.Errorf("ReplyTo = %+v, want a second address named %q", m.ReplyTo, tt.want)
			}
		})
	}
}

// TestParseWrittenName: when net/mail decodes some encoded-words and leaves
// the rest, WrittenName decodes the name as written in the header, where the
// space between two encoded-words goes; "" otherwise (review of PR #53).
func TestParseWrittenName(t *testing.T) {
	for _, tt := range []struct{ name, from, want string }{
		{"good word, then unpadded base64", "=?utf-8?Q?Meta?= =?utf-8?B?TWFzaw?=", "MetaMask"},
		{"all decoded by net/mail", "=?utf-8?Q?Meta?= =?utf-8?B?TWFzaw==?=", ""},
		{"quoted, read by Name already", `"=?utf-8?Q?Meta?= =?utf-8?B?TWFzaw?="`, ""},
		{"plain", "Jane Doe", ""},
		// Thunderbird shows raw bytes past ASCII in Q as written, which Go
		// rejects (review of PR #53).
		{"Q with a raw UTF-8 letter", "=?utf-8?Q?P\u0430y?= =?utf-8?Q?Pal?=", "P\u0430yPal"},
		{"Q with a raw byte, quoted", "\"=?utf-8?Q?a@x.\u3164?= =?utf-8?Q?com?=\"", "a@x.\u3164com"},
		{"Q with a raw byte, recovered", "=?utf-8?Q?a@x.\u3164?= =?utf-8?Q?com?= x\x01y", "a@x.\u3164com x\x01y"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			m, err := Parse([]byte("From: "+tt.from+" <a@b.com>\r\n\r\nbody\r\n"), Options{})
			if err != nil {
				t.Fatal(err)
			}
			if m.From.WrittenName != tt.want {
				t.Errorf("WrittenName = %q, want %q (Name %q)", m.From.WrittenName, tt.want, m.From.Name)
			}
		})
	}
}

// TestParseMalformedEncodedWords: a word that can't be decoded stays as
// written, and the words around it are still decoded, as Thunderbird shows
// them (#43). Inside quotes too, where net/mail decodes nothing.
func TestParseMalformedEncodedWords(t *testing.T) {
	for _, tt := range []struct{ name, from, want, cut string }{
		// Name decodes the last group too, and CutName drops it, as
		// Thunderbird does: clients differ (review of #43).
		{"base64 without padding", "=?UTF-8?B?UGF5UGFsIA?=", "PayPal ", "PayPal"},
		{"base64 without padding, quoted", `"=?UTF-8?B?UGF5UGFsIA?="`, "PayPal ", "PayPal"},
		{"base64 with part of its padding", "=?UTF-8?B?UGF5UGFsIA=?=", "PayPal ", "PayPal"},
		{"base64 with only an incomplete group", "=?UTF-8?B?UA?=", "P", ""},
		{"unpadded base64 ending a name", "=?utf-8?B?U2VjdXJlIFBheVBhbA?=", "Secure PayPal", "Secure PayPa"},
		{"unpadded base64 cut to a name", "=?utf-8?B?REhMdG8?=", "DHLto", "DHL"},
		{"cut, in a header net/mail rejects", "=?utf-8?B?REhMdG8?= x\x01y", "DHLto x\x01y", "DHL x\x01y"},
		{"base64 with one character too many", "=?UTF-8?B?UGF5UGFsU?=", "PayPal", ""},
		{"RFC 2231 language", "=?utf-8*en?Q?Pay?= =?utf-8?Q?Pal?=", "PayPal", ""},
		{"base64 that isn't base64", "=?UTF-8?B?UGF5#UGFs?=", "=?UTF-8?B?UGF5#UGFs?=", ""},
		{"unknown charset before a good word", "=?x-foo?Q?x?= =?UTF-8?B?UGF5UGFs?=", "=?x-foo?Q?x?=PayPal", ""},
		{"unknown charset before a good word, quoted", `"=?x-foo?Q?x?= =?UTF-8?B?UGF5UGFs?="`, "=?x-foo?Q?x?=PayPal", ""},
		{"unknown charset after a good word, quoted", `"=?UTF-8?B?UGF5UGFs?= =?bogus?Q?x?="`, "PayPal=?bogus?Q?x?=", ""},
		{"unknown charset between words", "Support =?bogus?Q?x?= =?UTF-8?B?UGF5UGFs?= Team", "Support =?bogus?Q?x?=PayPal Team", ""},
		{"not an encoded-word", `"=?UTF-8?X?UGF5UGFs?= =?UTF-8?B?UGF5UGFs?="`, "=?UTF-8?X?UGF5UGFs?= PayPal", ""},
		// net/mail decodes the first word and leaves the unpadded one, so
		// Name keeps the space between them, but Thunderbird's reading,
		// from the header as written, doesn't (review of PR #53).
		{"good word, then unpadded base64", "=?utf-8?Q?Pay?= =?utf-8?B?UGFsIFN1cHBvcnQ?=", "Pay Pal Support", "PayPal Suppo"},
		{"good word, then unpadded base64 cut short", "=?utf-8?Q?Meta?= =?utf-8?B?TWFzaw?=", "Meta Mask", "MetaMas"},
		// Go rejects Q with raw bytes past ASCII, so a strict client's
		// reading keeps it encoded; WrittenName has the lenient one.
		{"Q with a raw UTF-8 letter", "=?utf-8?Q?P\u0430y?= =?utf-8?Q?Pal?=", "=?utf-8?Q?P\u0430y?= Pal", "=?utf-8?Q?P\u0430y?=Pal"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			m, err := Parse([]byte("From: "+tt.from+" <a@b.com>\r\n\r\nbody\r\n"), Options{})
			if err != nil {
				t.Fatal(err)
			}
			if m.From.Name != tt.want || m.From.Address != "a@b.com" {
				t.Errorf("From = %q <%s>, want %q <a@b.com>", m.From.Name, m.From.Address, tt.want)
			}
			if m.From.CutName != tt.cut {
				t.Errorf("CutName = %q, want %q", m.From.CutName, tt.cut)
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

// replyToList is an email whose Reply-To header lists n copies of addr,
// followed by the extra addresses.
func replyToList(n int, addr string, extra ...string) []byte {
	list := make([]string, 0, n+len(extra))
	for range n {
		list = append(list, addr)
	}
	list = append(list, extra...)
	return []byte("From: jane@example.com\r\nReply-To: " + strings.Join(list, ", ") + "\r\n\r\nbody\r\n")
}

// A long Reply-To list used to take time that grew with its square (#45):
// 40,000 addresses took 10 s, longer than a worker gives a job.
func TestParseLongReplyToIsFast(t *testing.T) {
	raw := replyToList(40000, "a@b.c")
	start := time.Now()
	m, err := Parse(raw, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("parsing 40,000 Reply-To addresses took %v, want well under a second", d)
	}
	if len(m.ReplyTo) != maxReplyTo {
		t.Errorf("kept %d addresses, want %d", len(m.ReplyTo), maxReplyTo)
	}
}

// Past maxReplyTo, an address is kept only if a rule could still score it,
// so one that matters at the end of a long list still reaches the rules,
// whatever pads the list, and the report says how many were dropped.
func TestParseReplyToLimit(t *testing.T) {
	domains := func(m *Message) []string {
		var out []string
		for _, a := range m.ReplyTo {
			out = append(out, a.Domain)
		}
		return out
	}
	numbered := func(format string, n int) []string {
		var out []string
		for i := range n {
			out = append(out, fmt.Sprintf(format, i))
		}
		return out
	}
	note := func(n int) string {
		return fmt.Sprintf("Reply-To: %d addresses dropped; kept the first 50, then only those a rule could still score", n)
	}
	tests := []struct {
		name     string
		raw      []byte
		kept     int
		lastKept string // domain of the last kept address
		dropped  string // the parse error, or "" for none
	}{
		{"at the limit: all kept, no error", replyToList(maxReplyTo, "jane@example.com"), maxReplyTo, "example.com", ""},
		{"new domain at the end is kept", replyToList(60, "jane@example.com", "pay@evil.net"), maxReplyTo + 1, "evil.net", note(10)},
		// Two, so REPLY_TO_MISMATCH still scores twice.
		{"second other-domain address is kept, third is not", replyToList(60, "jane@example.com", "a@evil.net", "b@evil.net", "c@evil.net"),
			maxReplyTo + 2, "evil.net", note(11)},
		{"once every rule has its share, the rest are dropped", replyToList(0, "", numbered("x@d%d.example", 150)...),
			maxReplyTo, "d49.example", note(100)},
		// Padding found in review: subdomains of From's domain, or domains
		// with no registered domain, used to fill the cap first. Three
		// subdomains are kept for the DNS rules: they look up two and
		// report that they skipped the third.
		{"subdomain padding can't push out the reply address", replyToList(50, "ceo@example.com", append(numbered("a@s%d.example.com", 50), "pay@evil.net")...),
			maxReplyTo + 4, "evil.net", note(47)},
		{"no-TLD padding can't push out the reply address", replyToList(50, "ceo@example.com", append(numbered("x@host%d", 50), "pay@evil.net")...),
			maxReplyTo + 3, "evil.net", note(48)},
		// SENDER_DOMAIN_NO_TLD reads Reply-To too.
		{"IP literal padding can't push out no-TLD domains", replyToList(50, "ceo@example.com", append(numbered("c@[192.0.2.%d]", 50), "x@host1", "x@host2")...),
			maxReplyTo + 2, "host2", note(50)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := Parse(tt.raw, Options{})
			if err != nil {
				t.Fatal(err)
			}
			got := domains(m)
			if len(got) != tt.kept || got[len(got)-1] != tt.lastKept {
				t.Errorf("kept %d ending in %q, want %d ending in %q", len(got), got[len(got)-1], tt.kept, tt.lastKept)
			}
			if tt.dropped == "" && len(m.ParseErrors) != 0 {
				t.Errorf("parse errors %q, want none", m.ParseErrors)
			}
			if tt.dropped != "" && !slices.Contains(m.ParseErrors, tt.dropped) {
				t.Errorf("parse errors %q, want %q", m.ParseErrors, tt.dropped)
			}
		})
	}
}

// The limit counts across Reply-To headers, so splitting a list over many
// headers doesn't get around it.
func TestParseReplyToLimitAcrossHeaders(t *testing.T) {
	var b strings.Builder
	b.WriteString("From: jane@example.com\r\n")
	for range 60 {
		b.WriteString("Reply-To: jane@example.com\r\n")
	}
	b.WriteString("Reply-To: pay@evil.net\r\n\r\nbody\r\n")
	m, err := Parse([]byte(b.String()), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(m.ReplyTo) != maxReplyTo+1 || m.ReplyTo[maxReplyTo].Domain != "evil.net" {
		t.Errorf("kept %d addresses; want %d ending in evil.net", len(m.ReplyTo), maxReplyTo+1)
	}
}

// The PARSE_ERROR rule shows 20 parse errors. The "dropped" note comes
// first, so 50 per-address errors before it can't hide it.
func TestParseReplyToDroppedNoteComesFirst(t *testing.T) {
	var list []string
	for i := range maxReplyTo {
		list = append(list, fmt.Sprintf("x@host%d", i)) // no TLD: one parse error each
	}
	for range 10 {
		list = append(list, "x@host0") // past the first 50, and adds nothing: dropped
	}
	m, err := Parse(replyToList(0, "", list...), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(m.ParseErrors) < 21 || !strings.Contains(m.ParseErrors[0], "addresses dropped") {
		t.Errorf("parse errors start %q; want the dropped note first, then the rest", m.ParseErrors[:min(3, len(m.ParseErrors))])
	}
}

// TestParseReturnPath: the topmost Return-Path is the one the delivering
// server wrote. The null sender <> and a missing header give nil; a header
// that doesn't parse is a ParseError, as for From (#18).
func TestParseReturnPath(t *testing.T) {
	for _, tt := range []struct {
		name, headers   string
		address, domain string // "" address with nil want means no ReturnPath
		wantNil         bool
		wantErr         string
	}{
		{"plain", "Return-Path: <bounce@em.Example.NET>", "bounce@em.Example.NET", "example.net", false, ""},
		{"topmost wins", "Return-Path: <a@first.example>\nReturn-Path: <b@second.example>", "a@first.example", "first.example", false, ""},
		{"null sender", "Return-Path: <>", "", "", true, ""},
		{"null sender with spaces", "Return-Path:  <> ", "", "", true, ""},
		{"missing", "", "", "", true, ""},
		{"unparseable", "Return-Path: not an address", "", "", false, "Return-Path: "},
		{"no registered domain", "Return-Path: <root@localhost>", "root@localhost", "", false, "Return-Path: root@localhost: "},
	} {
		t.Run(tt.name, func(t *testing.T) {
			m, err := Parse([]byte("From: a@example.org\n"+tt.headers+"\n\nbody\n"), Options{})
			if err != nil {
				t.Fatal(err)
			}
			if tt.wantNil {
				if m.ReturnPath != nil {
					t.Fatalf("ReturnPath = %+v, want nil", m.ReturnPath)
				}
				return
			}
			if m.ReturnPath == nil {
				t.Fatal("ReturnPath is nil")
			}
			if m.ReturnPath.Address != tt.address || m.ReturnPath.RegisteredDomain != tt.domain {
				t.Errorf("ReturnPath = %+v, want address %q, registered domain %q", m.ReturnPath, tt.address, tt.domain)
			}
			hasErr := slices.ContainsFunc(m.ParseErrors, func(e string) bool { return tt.wantErr != "" && strings.HasPrefix(e, tt.wantErr) })
			if (tt.wantErr != "") != hasErr || (tt.wantErr == "" && len(m.ParseErrors) != 0) {
				t.Errorf("ParseErrors = %q, want one starting %q", m.ParseErrors, tt.wantErr)
			}
		})
	}
}
