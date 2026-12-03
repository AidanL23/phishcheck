package rules

// levenshtein returns the edit distance between a and b: the fewest
// single-character inserts, deletes or substitutions that turn one into the
// other. "paypa1.com" -> "paypal.com" is 1.
//
// It counts runes, not bytes. Cyrillic "а" is two bytes in UTF-8, so a byte
// count would put "pаypal.com" at distance 2 from "paypal.com" and the
// lookalike rule would miss the most common homoglyph trick.
func levenshtein(a, b string) int {
	ra, rb := []rune(a), []rune(b)
	// Keep two rows of the table instead of the whole grid: row i only needs
	// row i-1. prev[j] is the distance between the first i-1 runes of a and
	// the first j runes of b.
	prev := make([]int, len(rb)+1)
	cur := make([]int, len(rb)+1)
	for j := range prev {
		prev[j] = j // "" -> b[:j] takes j inserts
	}
	for i := 1; i <= len(ra); i++ {
		cur[0] = i // a[:i] -> "" takes i deletes
		for j := 1; j <= len(rb); j++ {
			cost := 1
			if ra[i-1] == rb[j-1] {
				cost = 0
			}
			cur[j] = min(
				prev[j]+1,      // delete ra[i-1]
				cur[j-1]+1,     // insert rb[j-1]
				prev[j-1]+cost, // substitute, or keep if equal
			)
		}
		prev, cur = cur, prev // this row becomes the previous one
	}
	return prev[len(rb)] // after the last swap, prev holds the final row
}
