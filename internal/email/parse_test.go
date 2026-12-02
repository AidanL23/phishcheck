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
