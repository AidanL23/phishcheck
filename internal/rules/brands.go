package rules

import (
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/net/publicsuffix"
	"golang.org/x/text/unicode/norm"
)

// Brand is one organization phishers commonly impersonate.
type Brand struct {
	Name    string   // lowercase, no spaces; Day 4 matches it against host labels (paypal.com.evil.net)
	Phrases []string // lowercase words, single-spaced, matched as whole words in display names
	Domains []string // registered domains (eTLD+1) the brand really sends from; never free-mail like gmail.com. A * is one label: detran.*.gov.br
}

// brands is hand-curated and deliberately short: every entry is a source of
// false positives (a newsletter that mentions the brand), so a brand earns a
// place by being phished often, not by being well known.
var brands = []Brand{
	{Name: "paypal", Phrases: []string{"paypal"}, Domains: []string{"paypal.com"}},
	// outlook.com and live.com are left out: anyone can sign up for one and
	// call themselves "Microsoft Support".
	{Name: "microsoft", Phrases: []string{"microsoft", "office 365"}, Domains: []string{"microsoft.com", "office.com"}},
	// Same reason icloud.com is left out.
	{Name: "apple", Phrases: []string{"apple", "icloud"}, Domains: []string{"apple.com"}},
	{Name: "amazon", Phrases: []string{"amazon"}, Domains: []string{"amazon.com"}},
	// Same reason gmail.com is left out.
	{Name: "google", Phrases: []string{"google"}, Domains: []string{"google.com"}},
	{Name: "netflix", Phrases: []string{"netflix"}, Domains: []string{"netflix.com"}},
	{Name: "docusign", Phrases: []string{"docusign"}, Domains: []string{"docusign.com", "docusign.net"}},
	{Name: "dhl", Phrases: []string{"dhl"}, Domains: []string{"dhl.com", "dhl.de"}},
	{Name: "fedex", Phrases: []string{"fedex"}, Domains: []string{"fedex.com"}},
	{Name: "ups", Phrases: []string{"ups"}, Domains: []string{"ups.com"}},
	// Not bare "chase": it's a common first name, and "Chase Miller" from a
	// coworker's domain would fire on every email.
	{Name: "chase", Phrases: []string{"chase bank", "jpmorgan chase", "chase online"}, Domains: []string{"chase.com"}},
	{Name: "bankofamerica", Phrases: []string{"bank of america"}, Domains: []string{"bankofamerica.com"}},
	{Name: "wellsfargo", Phrases: []string{"wells fargo"}, Domains: []string{"wellsfargo.com"}},
	{Name: "linkedin", Phrases: []string{"linkedin"}, Domains: []string{"linkedin.com"}},
	{Name: "dropbox", Phrases: []string{"dropbox"}, Domains: []string{"dropbox.com", "dropboxmail.com"}},
	// Name keeps its dot so it never equals a host label: bare "crypto" is an
	// ordinary word in hosts and display names.
	{Name: "crypto.com", Phrases: []string{"crypto.com"}, Domains: []string{"crypto.com"}},
	// "Correios" is also Portuguese for post: Portugal's CTT signs as "CTT
	// Correios" from ctt.pt.
	{Name: "correios", Phrases: []string{"correios"}, Domains: []string{"correios.com.br", "ctt.pt"}},
	// banco.bradesco is under its own TLD, which ownsDomain already covers.
	{Name: "bradesco", Phrases: []string{"bradesco"}, Domains: []string{"bradesco.com.br"}},
	// Not bare "ledger": it's an accounting word ("General Ledger"). The
	// zendesk.com Ledger also mails from is shared, like gmail.com.
	{Name: "ledger", Phrases: []string{"ledger live", "ledger wallet", "ledger nano", "ledger support", "ledger security", "ledger recovery"},
		Domains: []string{"ledger.com", "ledger.fr", "ledgerwallet.com"}},
	{Name: "trustwallet", Phrases: []string{"trust wallet", "trustwallet"}, Domains: []string{"trustwallet.com"}},
	{Name: "metamask", Phrases: []string{"metamask"}, Domains: []string{"metamask.io", "metamask.com"}},
	// Its live country sites: mercadopago.com.ar is one edit from
	// mercadopago.com.br, so a missing one is a lookalike. Not
	// mercadopago.com.ve: MercadoLibre left Venezuela's business in 2017,
	// so it stays one, as docs/known-limitations.md notes (reviews of PR #53).
	{Name: "mercadopago", Phrases: []string{"mercado pago", "mercadopago"}, Domains: []string{
		"mercadopago.com", "mercadopago.com.ar", "mercadopago.com.br", "mercadopago.com.mx", "mercadopago.com.co",
		"mercadopago.cl", "mercadopago.com.pe", "mercadopago.com.uy", "mercadopago.com.ec", "mercadolivre.com.br",
	}},
	// Brazil's state traffic departments: one per state, each at
	// detran.<state>.gov.br, where the Public Suffix List makes every state
	// its own suffix. Not all of gov.br: lures spoof addresses there too (#51).
	// Goiás moved its Detran into the state's own domain. Bahia's, under
	// ba.gov.br, has no registered domain to match, so it isn't covered.
	{Name: "detran", Phrases: []string{"detran"}, Domains: []string{"detran.*.gov.br", "goias.gov.br"}},
	// Receita Federal answers taxpayers from rfb.gov.br addresses; its staff
	// also write from receita.fazenda.gov.br, under the Ministry of Finance
	// it belongs to, whose registered domain is fazenda.gov.br (review of
	// PR #53). Only the government registers under gov.br.
	{Name: "receitafederal", Phrases: []string{"receita federal"}, Domains: []string{"rfb.gov.br", "fazenda.gov.br"}},
}

// ownsDomain reports whether registered is one of b's real domains, or sits
// under b's own top-level domain (share.google, about.netflix). Only the
// brand can register names under a brand TLD, so anything under .google is
// Google's.
//
// icann must be true: the Public Suffix List treats any unknown TLD as a
// suffix too, so without that check login.paypal (there is no .paypal TLD)
// would count as PayPal's.
func (b Brand) ownsDomain(registered string) bool {
	if registered == "" {
		return false
	}
	if slices.ContainsFunc(b.Domains, func(d string) bool { return domainMatch(d, registered) }) {
		return true
	}
	suffix, icann := publicsuffix.PublicSuffix(registered)
	return icann && suffix == b.Name
}

// domainMatch reports whether registered is pattern, where a * in pattern
// stands for exactly one label.
func domainMatch(pattern, registered string) bool {
	before, after, wild := strings.Cut(pattern, "*")
	if !wild {
		return pattern == registered
	}
	label, ok := strings.CutPrefix(registered, before)
	if !ok {
		return false
	}
	label, ok = strings.CutSuffix(label, after)
	return ok && label != "" && !strings.Contains(label, ".")
}

// brandsInName returns every brand whose phrase appears as whole words in a
// display name. Whole words, so "Purchase" never matches and "Groups" isn't UPS.
func brandsInName(name string) []Brand {
	return brandsIn(nameWords(name))
}

// disguisedBrands returns the brands in a name read past its disguises. It only
// adds to brandsInName: what drops a hidden character can also join two words.
func disguisedBrands(name string) []Brand {
	// With each filler and control character as a space and without it:
	// "Wells\u3164Fargo" needs the first, "Pay\u3164Pal" the second. nameWords
	// puts a space at each end, so no phrase spans the two.
	var words strings.Builder
	for _, s := range []string{asRead(name), noHidden(dropControls(lunateSigma.Replace(name)))} {
		folded := foldLookalikes(s)
		words.WriteString(nameWords(folded))
		if strings.ContainsAny(s, capitalI) {
			words.WriteString(nameWords(capitalIAsL(s)))
		}
		if namesCryptoCom(folded) {
			words.WriteString(" crypto.com ")
		}
	}
	return append(brandsIn(words.String()), joinedBrands(name)...)
}

// joinedBrands finds a brand that fillers or control characters both split
// and end: "Pay\x00Pal\x01Support", "Wells\u3164Far\u3164go" (#44). Either
// can be read as a gap or as nothing, so a brand counts if, with spaces
// ignored, it runs from one word break to another across at least one of
// them. Real spaces alone never join words: "Linked In" is not LinkedIn.
func joinedBrands(name string) []Brand {
	if !strings.ContainsAny(name, fillers) && !strings.ContainsFunc(name, control) {
		return nil
	}
	// Each filler or control is a 0 byte, which noHidden and folding keep.
	marked := strings.Map(func(r rune) rune {
		if strings.ContainsRune(fillers, r) || control(r) {
			return 0
		}
		return r
	}, lunateSigma.Replace(name))
	var letters strings.Builder // the name's letters and digits, nothing else
	isBreak := map[int]bool{0: true}
	dots := map[int]bool{} // offsets in letters where a dot was
	var joins []int        // offsets in letters where a filler or control was
	// Signs that end a word end it here too, or NFKC spells ™ as letters
	// that hide "Pay\u3164Pal™" (review of PR #53).
	for _, r := range strings.ToLower(foldLookalikes(noHidden(signGaps(wordGaps.Replace(marked))))) {
		if letterOrDigit(r) {
			letters.WriteRune(r)
			continue
		}
		isBreak[letters.Len()] = true
		if r == '.' {
			dots[letters.Len()] = true
		}
		if r == 0 && (len(joins) == 0 || joins[len(joins)-1] != letters.Len()) {
			joins = append(joins, letters.Len())
		}
	}
	all := letters.String()
	isBreak[len(all)] = true
	var out []Brand
	for _, b := range brands {
		if slices.ContainsFunc(b.Phrases, func(p string) bool { return joinedPhrase(all, strings.ReplaceAll(p, " ", ""), isBreak, dots, joins) }) {
			out = append(out, b)
		}
	}
	return out
}

// joinedPhrase reports whether p is in all from one break to another with a
// join inside: a filler or control between two of its letters. joins is in
// order. A dot in p, as in crypto.com, must be a dot in the name too: all has
// letters and digits only, and "crypto com" is ordinary Portuguese.
func joinedPhrase(all, p string, isBreak, dots map[int]bool, joins []int) bool {
	bare := strings.ReplaceAll(p, ".", "")
	for from := 0; ; {
		i := strings.Index(all[from:], bare)
		if i < 0 {
			return false
		}
		start, end := from+i, from+i+len(bare)
		if isBreak[start] && isBreak[end] && dotsAt(p, start, dots) {
			if j, _ := slices.BinarySearch(joins, start+1); j < len(joins) && joins[j] < end {
				return true
			}
		}
		from = start + 1
	}
}

// dotsAt reports whether each dot in p is in dots, with p starting at start.
func dotsAt(p string, start int, dots map[int]bool) bool {
	n := start
	for _, r := range p {
		if r == '.' {
			if !dots[n] {
				return false
			}
			continue
		}
		n += utf8.RuneLen(r)
	}
	return true
}

// brandsIn returns every brand with a phrase in words, which nameWords wrote.
func brandsIn(words string) []Brand {
	var out []Brand
	for _, b := range brands {
		for _, p := range b.Phrases {
			if strings.Contains(words, " "+p+" ") || strings.Contains(words, " "+iOrL.Replace(p)+" ") {
				out = append(out, b)
				break // one hit per brand, so a brand never fires twice for one name
			}
		}
	}
	return out
}

// namesCryptoCom reports whether s has "crypto.com" in it, dot included: the
// bare words are ordinary Portuguese ("crypto com Maria"). One that ends a
// longer name, such as Learn-Crypto.com, is another site.
func namesCryptoCom(s string) bool {
	const site = "crypto.com"
	s = strings.ToLower(s)
	for {
		i := strings.Index(s, site)
		if i < 0 {
			return false
		}
		before := strings.TrimSuffix(s[:i], "-")
		last, _ := utf8.DecodeLastRuneInString(before)
		next, _ := utf8.DecodeRuneInString(s[i+len(site):])
		if !letterOrDigit(last) && !letterOrDigit(next) {
			return true
		}
		s = s[i+len(site)-1:] // keep the "m", so what follows isn't at the start
	}
}

func letterOrDigit(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) }

// capitalI holds the capital I's that pass for a lowercase l ("Paypa\u0406"),
// and the small palochka, which passes for either (#44).
const capitalI = "\u0406\u04c0\u0399\u04cf"

// iOrL writes i and l as one letter, a click consonant that no brand has.
var iOrL = strings.NewReplacer("I", "\u01c0", "i", "\u01c0", "L", "\u01c0", "l", "\u01c0")

// capitalIAsL folds s as foldLookalikes does, and writes i and l as one letter
// in each disguised word that has a capitalI. Only there, so neither
// "Іван Appie" nor "LCloud DІY" names Apple.
func capitalIAsL(s string) string {
	return eachWord(s, func(word string) string {
		folded := foldWord(word)
		if folded != word && strings.ContainsAny(word, capitalI) {
			return iOrL.Replace(folded)
		}
		return folded
	})
}

// visible returns s as a reader sees it. NFKC folds lookalike forms to plain
// ones (fullwidth "ＰａｙＰａｌ" -> "PayPal", "＠" -> "@"), and dropping
// invisible format characters (zero-width space, soft hyphen) and combining
// marks stops "Pay\u200bPal" from hiding the brand.
func visible(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.In(r, unicode.Cf, unicode.Mn) {
			return -1
		}
		return r
	}, norm.NFKC.String(s))
}

// lunateSigma keeps Greek lunate sigmas looking like C. NFKC would make them
// ordinary sigmas, so they become the Cyrillic letters foldLookalikes knows.
var lunateSigma = strings.NewReplacer("\u03f9", "\u0421", "\u03f2", "\u0441")

// fillers are the Hangul fillers, which draw a blank gap.
const fillers = "\u115f\u1160\u3164\uffa0"

// fillerSpaces reads each Hangul filler as the gap it draws. Unicode classes
// them as letters, so without it "x.com\u3164Smith" is one word (#44).
var fillerSpaces = strings.NewReplacer("\u115f", " ", "\u1160", " ", "\u3164", " ", "\uffa0", " ")

// wordGaps puts a space where a reader sees a word end: at Hangul fillers,
// which draw a blank gap, and at signs NFKC would spell with Latin letters
// joined to the word, making the Cyrillic "МТС™" look mixed. Also at a
// superscript TM or SM and at the letter-class apostrophe U+02BC, which
// would join "PayPal" to what follows (#44).
var wordGaps = strings.NewReplacer(
	"\u115f", " ", "\u1160", " ", "\u3164", " ", "\uffa0", " ",
	"™", " ", "℠", " ", "№", " ", "\u2139", " ", "\u24c2\ufe0f", " ", // the last two are emoji: ℹ and Ⓜ
	"\u1d40\u1d39", " ", "\u02e2\u1d39", " ", "\u02bc", " ",
	// unassigned1252: no client draws them, but they part words, as on main:
	// "МТС\u0081PаyPal" names PayPal. The second brand reading drops them,
	// for "Pay\u0081Pal" (review of #44).
	"\u0081", " ", "\u008d", " ", "\u008f", " ", "\u0090", " ", "\u009d", " ",
)

// asRead returns a display name as a reader sees it, lookalikes not yet folded.
func asRead(name string) string {
	return scriptGaps(noHidden(signGaps(wordGaps.Replace(lunateSigma.Replace(name)))))
}

// signGaps puts a space at a mark that NFKC spells with Latin letters, such
// as Ⓡ or ℡, where it touches a word with no Latin letters on one side only:
// "МТСⓇ" would otherwise read as the mixed word "MTCR" (#44), and "уⓇDetran"
// hide Detran. Next to a Latin word the mark stays, so "Ⓡаypal" still folds,
// and so does one between two words with no Latin letters, which reads as a
// letter of one disguised word. Circled letters other than Ⓡ and Ⓜ are not
// marks: "ⓅауⓅаⓁ" spells PayPaL (review of #44). A mark that ends a Latin
// word is a gap too, or "PayPalⓇ" reads as "PayPalR" (review of PR #53).
func signGaps(s string) string {
	if isASCII(s) {
		return s
	}
	runes := []rune(s)
	var b strings.Builder
	for i, r := range runes {
		if latinSign(r) && !circledLetter(r) && (nonLatinWord(runes[:i], -1) != nonLatinWord(runes[i+1:], 1) || i > 0 && latinLetter(runes[i-1]) && wordEnds(runes[i+1:])) {
			b.WriteByte(' ')
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// wordEnds reports whether nothing of a word follows: past what can't be seen,
// runes is empty or goes on with no letter, digit or circled letter, which can
// spell one ("ⓇⓄ"). "CryptoⓇ\u200bМТС" draws Ⓡ touching МТС.
func wordEnds(runes []rune) bool {
	i := slices.IndexFunc(runes, func(r rune) bool { return !invisible(r) && !unicode.Is(unicode.Mn, r) })
	return i < 0 || !letterOrDigit(runes[i]) && !(runes[i] >= '\u24b6' && runes[i] <= '\u24e9')
}

// circledLetter reports whether r is a circled Latin letter other than Ⓡ and
// Ⓜ, the two used as marks after a name.
func circledLetter(r rune) bool {
	return r >= '\u24b6' && r <= '\u24e9' && r != '\u24c7' && r != '\u24c2'
}

// latinSign reports whether r is a sign that NFKC spells with Latin letters:
// ™ is "TM", ㎒ is "MHz".
func latinSign(r rune) bool {
	if r < utf8.RuneSelf || unicode.IsLetter(r) {
		return false
	}
	plain := norm.NFKC.String(string(r))
	if plain == string(r) {
		return false
	}
	for _, p := range plain {
		if p >= utf8.RuneSelf || !unicode.IsLetter(p) {
			return false
		}
	}
	return true
}

// nonLatinWord reports whether the letters next to a sign, read from the end
// of runes (dir -1) or from its start (dir 1), are a word with no Latin letter.
func nonLatinWord(runes []rune, dir int) bool {
	i, end := 0, len(runes)
	if dir < 0 {
		i, end = len(runes)-1, -1
	}
	letters := 0
	for ; i != end && unicode.IsLetter(runes[i]); i += dir {
		if wordChar(runes[i]) && latinLetter(runes[i]) {
			return false
		}
		letters++
	}
	return letters > 0
}

// latinLetter reports whether r reads as a Latin letter once NFKC folds it.
func latinLetter(r rune) bool {
	plain, _ := utf8.DecodeRuneInString(norm.NFKC.String(string(r)))
	return unicode.Is(unicode.Latin, plain)
}

// scriptGaps puts a space where a Latin, Cyrillic or Greek letter meets a
// Chinese, Japanese or Korean one: "Amazonカス" is two words to a reader, but
// one to nameWords (#44).
func scriptGaps(s string) string {
	if isASCII(s) {
		return s
	}
	var b strings.Builder
	prev := rune(0)
	for _, r := range s {
		if (cjk(prev) && lookalikeScript(r)) || (lookalikeScript(prev) && cjk(r)) {
			b.WriteByte(' ')
		}
		b.WriteRune(r)
		prev = r
	}
	return b.String()
}

func cjk(r rune) bool {
	return unicode.In(r, unicode.Han, unicode.Hiragana, unicode.Katakana, unicode.Hangul)
}

func lookalikeScript(r rune) bool {
	return unicode.In(r, unicode.Latin, unicode.Cyrillic, unicode.Greek)
}

// noHidden is visible with more removed: variation selectors, fillers and
// unassigned characters. Only for the disguise checks, since it also joins the
// words on either side of one.
func noHidden(s string) string {
	return strings.Map(func(r rune) rune {
		if invisible(r) || unicode.Is(unicode.Mn, r) {
			return -1
		}
		return r
	}, norm.NFKC.String(s))
}

// invisible reports whether r is there without being seen: zero-width
// characters, soft hyphens, variation selectors and fillers. Combining accents
// are not invisible.
func invisible(r rune) bool {
	return unicode.In(r, unicode.Cf, unicode.Variation_Selector, unicode.Other_Default_Ignorable_Code_Point) ||
		strings.ContainsRune(unassigned1252, r)
}

// unassigned1252 are the C1 controls that Windows-1252 has no character for,
// so no client draws them (#44). The rest of U+0080-U+009F are left alone:
// Windows-1252 text labeled ISO-8859-1 puts real punctuation there, as in
// "Dick\u0092s".
const unassigned1252 = "\u0081\u008d\u008f\u0090\u009d"

// control reports whether r is an ASCII control character other than a space.
// U+0080-U+009F don't count: they turn up in honest mail, as Windows-1252
// punctuation labeled ISO-8859-1.
func control(r rune) bool {
	return (r < 0x20 || r == 0x7f) && !unicode.IsSpace(r)
}

func dropControls(s string) string {
	return strings.Map(func(r rune) rune {
		if control(r) {
			return -1
		}
		return r
	}, s)
}

// lookalikes maps letters of other alphabets to the Latin letter they are
// drawn like. Case matters: Cyrillic В looks like B, but в doesn't look like b.
// Only near-identical pairs, so µTorrent and the like are left alone.
var lookalikes = map[rune]rune{
	// Cyrillic
	'\u0410': 'A', '\u0412': 'B', '\u0415': 'E', '\u041a': 'K', '\u041c': 'M', '\u041d': 'H',
	'\u041e': 'O', '\u0420': 'P', '\u0421': 'C', '\u0422': 'T', '\u0423': 'Y', '\u0425': 'X',
	'\u0405': 'S', '\u0406': 'I', '\u0408': 'J', '\u04c0': 'I', '\u051a': 'Q', '\u051c': 'W',
	'\u0430': 'a', '\u0435': 'e', '\u043a': 'k', '\u043e': 'o', '\u0440': 'p', '\u0441': 'c',
	'\u0443': 'y', '\u0445': 'x', '\u0455': 's', '\u0456': 'i', '\u0458': 'j', '\u04bb': 'h',
	'\u04cf': 'l', '\u0501': 'd', '\u051b': 'q', '\u051d': 'w', '\u04bd': 'e', '\u048f': 'p',
	// Greek
	'\u0391': 'A', '\u0392': 'B', '\u0395': 'E', '\u0396': 'Z', '\u0397': 'H', '\u0399': 'I',
	'\u039a': 'K', '\u039c': 'M', '\u039d': 'N', '\u039f': 'O', '\u03a1': 'P', '\u03a4': 'T',
	'\u03a5': 'Y', '\u03a7': 'X',
	'\u03b1': 'a', '\u03b9': 'i', '\u03ba': 'k', '\u03bd': 'v', '\u03bf': 'o', '\u03c1': 'p',
	'\u03c5': 'u',
	// Armenian, Cherokee and Tai Le: only the ones seen in phishing_pot sender names
	'\u0585': 'o', '\u0578': 'n', '\u057d': 'u', '\u13b7': 'M', '\u13a0': 'D', '\u13de': 'L',
	'\u1959': 'u',
}

// eachWord returns s with every word replaced by f(word). A word is a run of
// letters, so "IT-отдел" is two. A loop, not a regexp: a name can be megabytes.
func eachWord(s string, f func(string) string) string {
	var b strings.Builder
	start := -1 // of the word being read
	for i, r := range s {
		if unicode.IsLetter(r) {
			if start < 0 {
				start = i
			}
			continue
		}
		if start >= 0 {
			b.WriteString(f(s[start:i]))
			start = -1
		}
		b.WriteRune(r)
	}
	if start >= 0 {
		b.WriteString(f(s[start:]))
	}
	return b.String()
}

// foldLookalikes rewrites "Pаypal" (Cyrillic а) as "Paypal".
func foldLookalikes(s string) string {
	if isASCII(s) {
		return s
	}
	return eachWord(s, foldWord)
}

// foldDomain is foldLookalikes for a domain, where a label needs no Latin
// letter: "аррӏе.com", all Cyrillic, draws as apple.com (review of PR #53).
// Only the exact brand domain it folds to counts, so a real Cyrillic domain
// would have to spell one letter for letter.
func foldDomain(s string) string {
	if isASCII(s) {
		return s
	}
	return eachWord(s, func(word string) string { return foldLetters(word, false) })
}

// foldWord changes a word only if it has a Latin letter and every other letter
// is a lookalike: names really written in Cyrillic or Greek, and mixes like
// "Webинар", stay as they are.
func foldWord(word string) string {
	return foldLetters(word, true)
}

// foldLetters folds word if every letter is Latin or a lookalike, and, with
// needLatin, at least one is Latin.
func foldLetters(word string, needLatin bool) string {
	if isASCII(word) {
		return word
	}
	hasLatin, allLatin := false, true
	folded := strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Latin, r) {
			hasLatin = true
			return r
		}
		if l, ok := lookalikes[r]; ok {
			return l
		}
		allLatin = false
		return r
	}, word)
	if (hasLatin || !needLatin) && allLatin {
		return folded
	}
	return word
}

// splitByInvisible reports whether an invisible or control character is between two
// letters or digits of a word. Only Latin, Cyrillic and Greek letters count:
// emoji, Arabic and Indic scripts need joiners and selectors to display correctly.
//
// An unassigned1252 character counts only between two ASCII letters. UTF-8
// labeled ISO-8859-1 puts them after a letter such as Ã or Ñ: "Ícaro" arrives
// as "Ã\u008dcaro", and "с" as "Ñ\u0081", in honest names. A run of them
// counts as one: "Pay\u0081\u008dPal" (review of PR #53).
func splitByInvisible(s string) bool {
	afterLetter, hidden, unassigned := false, false, false
	prev := rune(0)
	for _, r := range s {
		switch {
		case strings.ContainsRune(unassigned1252, r):
			unassigned = unassigned || afterLetter && asciiLetter(prev)
		case invisible(r) || control(r):
			hidden = afterLetter
		case wordChar(r):
			if hidden || (unassigned && asciiLetter(r)) {
				return true
			}
			afterLetter, unassigned = true, false
		case unicode.Is(unicode.Mn, r):
			// an accent belongs to the letter before it
		default:
			afterLetter, hidden, unassigned = false, false, false
		}
		prev = r
	}
	return false
}

func asciiLetter(r rune) bool { return r < utf8.RuneSelf && unicode.IsLetter(r) }

// wordChar reports whether r is a digit or a Latin, Cyrillic or Greek letter,
// in any style: NFKC turns a bold "\U0001d40f" into "P".
func wordChar(r rune) bool {
	if r < utf8.RuneSelf {
		return letterOrDigit(r)
	}
	// U+2139 is the information emoji, which Unicode classes as a letter.
	if !unicode.In(r, unicode.L, unicode.Nd) || r == '\u2139' {
		return false
	}
	plain, _ := utf8.DecodeRuneInString(norm.NFKC.String(string(r)))
	return plain >= '0' && plain <= '9' || unicode.In(plain, unicode.Latin, unicode.Cyrillic, unicode.Greek)
}

// nameWords lowercases s into single-spaced words with a space at each end:
// "PayPal-Support (2)" -> " paypal support 2 ". A switch between letters and
// digits also splits, so "Microsoft365" and "Office365" match "microsoft" and
// "office 365".
func nameWords(s string) string {
	const sep, letter, digit = 0, 1, 2
	var b strings.Builder
	b.WriteByte(' ')
	prev := sep // class of the last thing written
	for _, r := range strings.ToLower(visible(s)) {
		cls := sep
		switch {
		case unicode.IsLetter(r):
			cls = letter
		case unicode.IsDigit(r):
			cls = digit
		}
		if cls == sep {
			if prev != sep {
				b.WriteByte(' ')
				prev = sep
			}
			continue
		}
		if prev != sep && prev != cls {
			b.WriteByte(' ') // "microsoft365" -> "microsoft 365"
		}
		b.WriteRune(r)
		prev = cls
	}
	if prev != sep {
		b.WriteByte(' ')
	}
	return b.String()
}
