package rules

import (
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/net/publicsuffix"
	"golang.org/x/text/unicode/norm"

	"github.com/AidanL23/phishcheck/internal/email"
)

// Brand is one organization phishers commonly impersonate.
type Brand struct {
	Name    string   // lowercase, no spaces; Day 4 matches it against host labels (paypal.com.evil.net)
	Phrases []string // lowercase words, single-spaced, matched as whole words in display names
	Word    string   // an everyday word that is also the brand's name; it counts only if the mail has one of Beside too
	Beside  []string // what mail about the brand says, matched as whole words in the subject and body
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
	// "Ledger" is also an accounting word ("General Ledger"). The zendesk.com
	// Ledger also mails from is shared, like gmail.com.
	{Name: "ledger", Phrases: []string{"ledger live", "ledger wallet", "ledger nano", "ledger support", "ledger security", "ledger recovery"},
		Word: "ledger", Beside: []string{"ledger live", "ledger wallet", "ledger nano", "ledger stax", "ledger flex", "ledger device", "recovery phrase", "hardware wallet"},
		Domains: []string{"ledger.com", "ledger.fr", "ledgerwallet.com"}},
	{Name: "trustwallet", Phrases: []string{"trust wallet", "trustwallet"}, Domains: []string{"trustwallet.com"}},
	{Name: "metamask", Phrases: []string{"metamask"}, Domains: []string{"metamask.io", "metamask.com"}},
	// Its live country sites: mercadopago.com.ar is one edit from
	// mercadopago.com.br, so a missing one is a lookalike. Not
	// mercadopago.com.ve: MercadoLibre left Venezuela's business in 2017,
	// so it stays one, as docs/known-limitations.md notes (reviews of PR #53).
	{Name: "mercadopago", Phrases: []string{"mercado pago", "mercadopago", "mercado livre", "mercadolivre"}, Domains: []string{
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
	// The most imitated names in the Phase 2 work list that weren't here yet
	// (#71). Left out: WordPress, the default sender name of every WordPress
	// site; Norton and Lowe's, also surnames; EDEKA, also the name of its
	// independent shops; and Decathlon, with a site in some 60 countries.
	{Name: "coinbase", Phrases: []string{"coinbase"}, Domains: []string{"coinbase.com"}},
	{Name: "binance", Phrases: []string{"binance"}, Domains: []string{"binance.com", "binance.us"}},
	{Name: "opensea", Phrases: []string{"opensea"}, Domains: []string{"opensea.io"}},
	{Name: "trezor", Phrases: []string{"trezor"}, Domains: []string{"trezor.io", "satoshilabs.com"}},
	// With its dot for the same reason as crypto.com: ripple-yoga.com and
	// tipple.com have nothing to do with it.
	{Name: "ripple.com", Word: "ripple", Beside: []string{"xrp", "xrpl"}, Domains: []string{"ripple.com"}},
	{Name: "nubank", Phrases: []string{"nubank"}, Domains: []string{"nubank.com.br", "marketingnubank.com.br"}},
	{Name: "bancodobrasil", Phrases: []string{"banco do brasil", "ourocard"}, Domains: []string{"bb.com.br", "bancodobrasil.com.br"}},
	{Name: "itau", Phrases: []string{"itau", "ita\u00fa", "itaucard"}, Domains: []string{"itau.com.br", "itau-unibanco.com.br"}},
	// Its larger country sites, and .lidl, which ownsDomain covers.
	{Name: "lidl", Phrases: []string{"lidl"}, Domains: []string{
		"lidl.com", "lidl.de", "lidl.at", "lidl.ch", "lidl.fr", "lidl.be", "lidl.nl", "lidl.lu", "lidl.es", "lidl.pt", "lidl.it",
		"lidl.co.uk", "lidl.ie", "lidl.dk", "lidl.se", "lidl.fi", "lidl.pl", "lidl.cz", "lidl.sk", "lidl.hu", "lidl.ro", "lidl.bg",
		"lidl.hr", "lidl.si", "lidl.rs", "lidl.lt", "lidl.lv", "lidl.ee", "lidl-hellas.gr",
	}},
	{Name: "adac", Phrases: []string{"adac"}, Domains: []string{"adac.de"}},
	{Name: "aok", Phrases: []string{"aok"}, Domains: []string{"aok.de", "aok-bv.de"}},
	// Also a surname.
	{Name: "mcafee", Phrases: []string{"mcafee support", "mcafee security", "mcafee antivirus", "mcafee total", "mcafee protection", "mcafee team", "mcafee payment", "mcafee renewal"},
		Word: "mcafee", Beside: []string{"antivirus", "anti virus", "virus protection", "antivirenschutz", "virenschutz", "total protection", "your pc", "your device", "your devices", "mcafee subscription", "mcafee account", "mcafee plan", "mcafee abonnement"},
		Domains: []string{"mcafee.com"}},
	{Name: "costco", Phrases: []string{"costco"}, Domains: []string{"costco.com", "costco.ca", "costco.co.uk", "costcotravel.com"}},
	{Name: "walmart", Phrases: []string{"walmart"}, Domains: []string{"walmart.com", "walmart.ca", "walmart.com.mx"}},
	{Name: "homedepot", Phrases: []string{"home depot", "homedepot"}, Domains: []string{"homedepot.com", "homedepot.ca", "homedepot.com.mx"}},
	{Name: "harborfreight", Phrases: []string{"harbor freight", "harborfreight"}, Domains: []string{"harborfreight.com"}},
	{Name: "temu", Phrases: []string{"temu"}, Domains: []string{"temu.com", "temuemail.com", "temumail.com", "temuofficial.com", "temufavor.com"}},
	{Name: "aarp", Phrases: []string{"aarp"}, Domains: []string{"aarp.org"}},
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

// disguisedWords returns the words of a name read past its disguises. It only
// adds to nameWords: what drops a hidden character can also join two words.
func disguisedWords(name string) string {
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
	return words.String()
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

// brandsByWord returns the brands whose Word is in words, a sender's name, if
// the mail is about them.
func brandsByWord(m *email.Message, words string) []Brand {
	var out []Brand
	for _, b := range brands {
		if b.Word == "" || !strings.Contains(words, " "+b.Word+" ") && !strings.Contains(words, " "+iOrL.Replace(b.Word)+" ") {
			continue
		}
		if slices.ContainsFunc(mailWords(m), func(said string) bool {
			return slices.ContainsFunc(b.Beside, func(p string) bool { return strings.Contains(said, " "+p+" ") })
		}) {
			out = append(out, b)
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
	"™", " ", "℠", " ", "№", " ", "℡", " ", "\u2139", " ", "\u24c2\ufe0f", " ", // the last two are emoji: ℹ and Ⓜ
	"\u1d40\u1d39", " ", "\u02e2\u1d39", " ", "\u02bc", " ",
)

// markGaps match Ⓡ or Ⓜ where a reader sees a sign, not the letter NFKC spells:
// ending a word ("PayPalⓇ"), or where exactly one of the words it touches is
// in another alphabet ("жⓇPayPal", "ⓇМТС"). Anywhere else it is a letter:
// "Ⓜicrosoft", "ⒶⓂⒶⓏⓄⓃ". Ⓐ-ⓩ are the circled letters, and
// [^\PL\p{Latin}\p{Common}] is a letter of another alphabet.
var markGaps = []*regexp.Regexp{
	regexp.MustCompile(`([\pLⒶ-ⓩ])[ⓇⓂ]([^\pLⒶ-ⓩ]|$)`),
	regexp.MustCompile(`((?:^|\PL)[^\PL\p{Latin}\p{Common}]+)[ⓇⓂ]([^\PL\p{Latin}\p{Common}]*\p{Latin}|\PL|$)`),
	regexp.MustCompile(`(^|\PL|\p{Latin}[^\PL\p{Latin}\p{Common}]*)[ⓇⓂ]([^\PL\p{Latin}\p{Common}]+(?:\PL|$))`),
}

// asRead returns a display name as a reader sees it, lookalikes not yet folded.
func asRead(name string) string {
	name = wordGaps.Replace(lunateSigma.Replace(name))
	for _, gap := range markGaps {
		name = gap.ReplaceAllString(name, "$1 $2")
	}
	return scriptGaps(noHidden(name))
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
	return unicode.In(r, unicode.Cf, unicode.Variation_Selector, unicode.Other_Default_Ignorable_Code_Point)
}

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
func splitByInvisible(s string) bool {
	afterLetter, hidden := false, false
	for _, r := range s {
		switch {
		case invisible(r) || control(r):
			hidden = afterLetter
		case wordChar(r):
			if hidden {
				return true
			}
			afterLetter = true
		case unicode.Is(unicode.Mn, r):
			// an accent belongs to the letter before it
		default:
			afterLetter, hidden = false, false
		}
	}
	return false
}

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
