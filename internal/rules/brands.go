package rules

import (
	"slices"
	"strings"
	"unicode"

	"golang.org/x/net/publicsuffix"
	"golang.org/x/text/unicode/norm"
)

// Brand is one organization phishers commonly impersonate.
type Brand struct {
	Name    string   // lowercase, no spaces; Day 4 matches it against host labels (paypal.com.evil.net)
	Phrases []string // lowercase words, single-spaced, matched as whole words in display names
	Domains []string // registered domains (eTLD+1) the brand really sends from; never free-mail like gmail.com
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
	if slices.Contains(b.Domains, registered) {
		return true
	}
	suffix, icann := publicsuffix.PublicSuffix(registered)
	return icann && suffix == b.Name
}

// brandsInName returns every brand whose phrase appears as whole words in a
// display name. Whole words, so "Purchase" never matches and "Groups" isn't UPS.
func brandsInName(name string) []Brand {
	words := nameWords(name)
	var out []Brand
	for _, b := range brands {
		for _, p := range b.Phrases {
			if strings.Contains(words, " "+p+" ") {
				out = append(out, b)
				break // one hit per brand, so a brand never fires twice for one name
			}
		}
	}
	return out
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

// nameWords lowercases s into single-spaced words with a space at each end:
// "PayPal-Support (2)" -> " paypal support 2 ". A switch between letters and
// digits also splits, so "Microsoft365" and "Office365" match "microsoft" and
// "office 365". Cyrillic lookalikes ("Pаypal" with a Cyrillic а) still slip
// through; homoglyph tables are out of scope (guide §4.2).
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
