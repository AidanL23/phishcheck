package email_test

import (
	"slices"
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
