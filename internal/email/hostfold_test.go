package email

import (
	"testing"
	"unicode"
	"unicode/utf8"

	"golang.org/x/net/idna"
)

// TestIgnoredInHost: ignoredInHost is exactly what UTS #46 maps to nothing.
func TestIgnoredInHost(t *testing.T) {
	browser := idna.New(idna.MapForLookup(), idna.Transitional(false))
	for r := rune(utf8.RuneSelf); r <= unicode.MaxRune; r++ {
		// The error is about validity; the mapping is returned either way.
		mapped, _ := browser.ToUnicode("a" + string(r) + "b")
		if got, want := unicode.Is(ignoredInHost, r), mapped == "ab"; got != want {
			t.Errorf("%U: ignored = %v, want %v", r, got, want)
		}
	}
}
