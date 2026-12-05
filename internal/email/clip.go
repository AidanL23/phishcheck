package email

import (
	"fmt"
	"unicode/utf8"
)

// MaxURLBytes is the longest URL that URLs() returns. Real links are rarely
// over a few hundred bytes; a 100 KB one is padding meant to bloat the report.
// 2 KB keeps the host and the start of the path, which is what an analyst
// blocks on.
const MaxURLBytes = 2048

// Clip cuts s to at most limit bytes and says how much it dropped, so a
// clipped value is never mistaken for the whole one:
// "http://x/aaaa...[9000 more bytes]".
//
// The cut moves back to the start of a rune. A string that ends halfway
// through a UTF-8 character is invalid, and proto.Marshal rejects invalid
// UTF-8 in a string field, so one bad cut would fail the whole report.
func Clip(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	cut := limit
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return fmt.Sprintf("%s...[%d more bytes]", s[:cut], len(s)-cut)
}
