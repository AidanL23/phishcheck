package rules

import "testing"

func TestLevenshtein(t *testing.T) {
	tests := []struct {
		a, b string
		want int
	}{
		// Edges: an empty side costs the other side's length.
		{"", "", 0},
		{"", "abc", 3},
		{"abc", "", 3},
		{"same", "same", 0},

		// One of each operation, the cases the lookalike rule exists for.
		{"paypa1.com", "paypal.com", 1},  // substitute
		{"paypall.com", "paypal.com", 1}, // insert
		{"paypl.com", "paypal.com", 1},   // delete
		{"paypal.co", "paypal.com", 1},   // dropped last letter of the TLD

		// Runes, not bytes: Cyrillic а (U+0430) is 2 bytes but one edit.
		{"p\u0430ypal.com", "paypal.com", 1},

		// A swap of two letters is 2 in plain Levenshtein (no transposition).
		// Kept as a row so nobody "fixes" it into a different algorithm unknowingly.
		{"payapl.com", "paypal.com", 2},

		// The textbook case, to check the table itself, not just distance 1.
		{"kitten", "sitting", 3},
	}
	for _, tt := range tests {
		// Distance must be symmetric, so check both orders.
		for _, p := range [][2]string{{tt.a, tt.b}, {tt.b, tt.a}} {
			if got := levenshtein(p[0], p[1]); got != tt.want {
				t.Errorf("levenshtein(%q, %q) = %d, want %d", p[0], p[1], got, tt.want)
			}
		}
	}
}
