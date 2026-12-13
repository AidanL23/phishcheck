package rules

import (
	"context"
	"strings"
	"testing"

	"github.com/AidanL23/phishcheck/internal/email"
)

// TestDisplayNameObfuscated: hidden characters inside a word and lookalike
// letters fire; emoji and names really written in another script must not.
func TestDisplayNameObfuscated(t *testing.T) {
	for _, tt := range []struct {
		name, from string
		want       int
	}{
		{"Cyrillic o in a Latin word", "Crypt\u043e.com", 1},
		{"Cyrillic capital", "\u0420ayPal", 1},
		{"Greek omicron", "Micros\u03bfft", 1},
		{"Cherokee capital", "\u13b7icrosoft", 1},
		{"Armenian n", "Krake\u0578", 1},
		{"zero-width space", "Pay\u200bPal", 1},
		{"run of variation selectors", "Cr\U000e0139\U000e0139ypto", 1},
		{"soft hyphen", "Pay\u00adPal", 1},
		{"Hangul filler", "Pay\u3164Pal", 1},
		{"hidden inside a Cyrillic word", "\u0421\u0431\u200b\u0435\u0440", 1},
		{"both tricks, one finding", "P\u200b\u0430yPal", 1},

		{"plain", "Jane Doe", 0},
		{"accents", "Jos\u00e9 N\u00fa\u00f1ez", 0},
		{"decomposed accents", "Jose\u0301 Nu\u0301n\u0303ez", 0},
		{"emoji with variation selector", "Sale\u2764\ufe0fNow", 0},
		{"emoji joined with ZWJ", "Dev \U0001f469\u200d\U0001f4bb Team", 0},
		{"tag-sequence flag", "\U0001f3f4\U000e0067\U000e0062\U000e0065\U000e006e\U000e0067\U000e007f England", 0},
		{"Cyrillic", "\u0418\u0432\u0430\u043d \u041f\u0435\u0442\u0440\u043e\u0432", 0},
		{"Cyrillic and Latin words", "\u0421\u0431\u0435\u0440 Bank", 0},
		{"Latin prefix on a Cyrillic word", "Web\u0438\u043d\u0430\u0440", 0},
		{"Greek", "\u0393\u03b9\u03ce\u03c1\u03b3\u03bf\u03c2", 0},
		{"Armenian", "\u0531\u0580\u0561\u0574 \u054d\u0561\u0580\u0578\u0575\u0561\u0576", 0},
		{"micro sign", "\u00b5Torrent", 0},
		{"Japanese with Latin", "\u682a\u5f0f\u4f1a\u793eABC", 0},
		{"Persian with ZWNJ", "\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645", 0},
		{"Hindi with ZWJ", "\u0915\u094d\u200d\u0937", 0},
		{"direction mark at the end", "Jane Doe\u200e", 0},
		{"BOM at the start", "\ufeffJane Doe", 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			m := &email.Message{From: addr(tt.from, "a@evil.net", "evil.net")}
			if got := check(displayNameObfuscated{}, m); len(got) != tt.want {
				t.Errorf("%+q: got %+v, want %d findings", tt.from, got, tt.want)
			}
		})
	}

	// No From, or one that didn't parse: nothing to judge.
	for _, from := range []*email.Address{nil, addr("P\u0430yPal", "", "")} {
		if got := check(displayNameObfuscated{}, &email.Message{From: from}); len(got) != 0 {
			t.Errorf("From %+v: got %+v, want none", from, got)
		}
	}
}

// TestBrandInDisguisedName: the brand rule reads a disguised name as a person would.
func TestBrandInDisguisedName(t *testing.T) {
	for _, tt := range []struct {
		name, from, domain, brand string // brand "" means no finding
	}{
		{"Cyrillic a", "P\u0430yPal", "evil.net", "paypal"},
		{"Cyrillic capital that only looks Latin as a capital", "\u0420ayPal \u0412ank", "evil.net", "paypal"},
		{"Hangul filler", "Pay\u3164Pal", "evil.net", "paypal"},
		{"crypto.com", "Crypto.com Security", "evil.net", "crypto.com"},
		{"crypto.com disguised", "Crypt\u043e.c\u043em", "evil.net", "crypto.com"},
		{"crypto.com itself", "Crypto.com", "crypto.com", ""},
		{"the word crypto", "Crypto Weekly", "example.org", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			m := &email.Message{From: addr(tt.from, "a@"+tt.domain, tt.domain)}
			got := check(displayNameBrandMismatch{}, m)
			if tt.brand == "" {
				if len(got) != 0 {
					t.Errorf("got %+v, want none", got)
				}
				return
			}
			if len(got) != 1 || !strings.Contains(got[0].Evidence, "(brand: "+tt.brand+")") {
				t.Errorf("got %+v, want one finding for %s", got, tt.brand)
			}
		})
	}
}

// TestDisguisedNameIsSuspicious is the name of phishing_pot sample-12766
// (issue #26), through the parser: with no link findings it must still score
// SUSPICIOUS, and the evidence must show both tricks.
func TestDisguisedNameIsSuspicious(t *testing.T) {
	raw := "From: \"=?UTF-8?B?Q3LzoIS586CEufOghLl586CEufOghLnzoIS5cPOghLnzoIS586CEuXTQvi5j86CEufOghLnzoIS50L5tIFNl86CEuWN1cvOghLlpdHkgTvOghLlvdGnzoIS5Y2XzoIS5?=\" <a@example.org>\n\nhi"
	m, err := email.Parse([]byte(raw), email.Options{})
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	obfuscated := displayNameObfuscated{}.Check(context.Background(), m)
	if len(obfuscated) != 1 {
		t.Fatalf("DISPLAY_NAME_OBFUSCATED: got %+v, want 1 finding", obfuscated)
	}
	for _, want := range []string{`reads as "Crypto.com Security Notice"`, `\U000e0139`, `\u043e`} {
		if !strings.Contains(obfuscated[0].Evidence, want) {
			t.Errorf("evidence %s does not contain %s", obfuscated[0].Evidence, want)
		}
	}
	all := append(obfuscated, displayNameBrandMismatch{}.Check(context.Background(), m)...)
	if got := Score(all); got.Total != suspiciousAt {
		t.Errorf("score = %d, want %d (SUSPICIOUS) from %+v", got.Total, suspiciousAt, all)
	}
}
