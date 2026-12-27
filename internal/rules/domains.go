package rules

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"
	"golang.org/x/text/unicode/norm"

	pb "github.com/AidanL23/phishcheck/gen/go/phishcheck/v1"
	"github.com/AidanL23/phishcheck/internal/email"
)

// Domain rules: whether a link's host imitates a brand, or hides where it goes.
// Like links.go, they read m.Links only and never resolve a name, and judge a
// wrapped link by its destination.

// urlPunycode fires on internationalized hostnames: xn--pypal-4ve.com shows
// in a mail client as "pаypal.com" with a Cyrillic а (U+0430), which no reader can
// tell apart from the real thing.
type urlPunycode struct{}

func (urlPunycode) ID() string { return "URL_PUNYCODE" }

func (r urlPunycode) Check(_ context.Context, m *email.Message) []Finding {
	// A sender proven to own an international domain links to it honestly, so
	// that is only LOW (#73), unless the link imitates a brand.
	ownSite := ""
	if trustedDMARCPass(m) {
		ownSite = m.From.RegisteredDomain
	}
	var out []Finding
	for _, l := range m.Links {
		d := destinationOf(m, l)
		h := idnHost(d.host)
		if !h.idn {
			continue
		}
		severity := pb.Severity_SEVERITY_MEDIUM
		if ownSite != "" && plainPunycode(h, ownSite) {
			severity = pb.Severity_SEVERITY_LOW
		}
		out = append(out, Finding{
			RuleID:      r.ID(),
			Severity:    severity,
			Description: "Link host uses international characters, which can imitate a familiar domain",
			// Host, not href: dedupe then merges every link to the same host.
			Evidence: h.evidence() + d.via(),
		})
	}
	return out
}

// plainPunycode reports whether h is on site, a sender's own, and is
// international only because site is. At most one name may stand below it, as
// in shop.bücher.de, because the sender may write anything there, also
// paypal.com. Nor does h count if a brand can be read in it once its
// lookalike letters and accents are plain, even run into another word.
func plainPunycode(h hostForms, site string) bool {
	rd := siteOf(h.ascii)
	below := strings.TrimSuffix(strings.TrimSuffix(h.ascii, rd), ".")
	if !sameDomain(rd, site) || strings.Contains(below, ".") || strings.HasPrefix(below, "xn--") || len(below) > 63 {
		return false
	}
	// Letter by letter, unlike foldDomain: a wrong match only keeps the
	// finding as it was.
	plain := strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Mn, r) {
			return -1
		}
		if l, ok := lookalikes[r]; ok {
			return l
		}
		return r
	}, norm.NFD.String(idnHost(rd).unicode))
	return !namesAnyBrand(below+"."+plain, plain) && !slices.ContainsFunc(brands, func(b Brand) bool {
		// Not a short name such as "ups", which is in many words.
		return len(b.Name) >= minLookalikeLabel && (strings.Contains(below+"."+plain, b.Name) || levenshtein(below, b.Name) == 1)
	})
}

// hostForms is one host in both spellings, so rules can compare what the
// reader sees (Unicode) and report what the DNS sees (ASCII, xn--).
type hostForms struct {
	ascii   string // xn-- form; what a browser actually looks up
	unicode string // what the reader sees; equal to ascii for plain hosts
	idn     bool   // has an xn-- label or a non-ASCII character
	decoded bool   // the xn-- labels are valid punycode
}

// idnHost converts host both ways. Hosts can arrive in either form: an href
// may hold raw Unicode ("http://pаypal.com/"), which browsers convert to
// xn-- themselves, so checking only for "xn--" would miss half of them.
// idna.Punycode is the lenient profile: it converts without rejecting
// hosts that break IDNA rules, because broken hosts are exactly the ones
// we want to see.
func idnHost(host string) hostForms {
	h := hostForms{ascii: host, unicode: host}
	if host == "" {
		return h
	}
	if a, err := idna.Punycode.ToASCII(host); err == nil {
		h.ascii = a
	}
	u, err := idna.Punycode.ToUnicode(h.ascii)
	if err == nil {
		h.unicode = u
	}
	// "." prefix so the first label is checked too: ".xn--pypal-4ve.com".
	h.idn = strings.Contains("."+h.ascii, ".xn--") || !isASCII(host)
	h.decoded = err == nil
	return h
}

// evidence shows the host as the DNS sees it, then as the reader sees it.
// %+q escapes every non-ASCII rune, so "p\u0430ypal.com" reveals the
// Cyrillic letter that looks identical in the plain form next to it.
func (h hostForms) evidence() string {
	switch {
	case !h.idn:
		return h.ascii
	case !h.decoded:
		// Invalid punycode never comes from a real registrar, only from
		// someone hand-crafting a host. Worth saying so.
		return fmt.Sprintf("%s (not valid punycode)", h.ascii)
	default:
		return fmt.Sprintf("%s (decodes to %s, spelled %+q)", h.ascii, h.unicode, h.unicode)
	}
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

// urlLookalikeDomain fires when a link's registered domain is one edit away
// from a brand's real domain: paypa1.com, paypall.com, pаypal.com (Cyrillic а).
type urlLookalikeDomain struct{}

func (urlLookalikeDomain) ID() string { return "URL_LOOKALIKE_DOMAIN" }

// minLookalikeLabel skips brand domains whose name part is shorter than this.
// One edit from "ups.com" is ubs.com (a real bank), ops.com, upz.com: short
// names have too many legitimate neighbors. dhl and ups are skipped; the
// brand-in-unrelated rule still catches dhl-delivery.net.
const minLookalikeLabel = 5

// lookalikeTargets is every brand domain long enough to compare against,
// built once from brands.go. crypto.com (a Name with a dot) is left out: the
// word is so common that cryptos.com and krypto.com are honest neighbors.
var lookalikeTargets = func() []string {
	var out []string
	for _, b := range brands {
		if strings.Contains(b.Name, ".") {
			continue
		}
		for _, d := range b.Domains {
			// A pattern names no one domain to be one edit from.
			if !strings.Contains(d, "*") && utf8.RuneCountInString(domainName(d)) >= minLookalikeLabel {
				out = append(out, d)
			}
		}
	}
	return out
}()

// domainName strips the public suffix from a registered domain:
// "paypal.com" -> "paypal", "amazon.co.uk" -> "amazon".
func domainName(rd string) string {
	suffix, _ := publicsuffix.PublicSuffix(rd)
	return strings.TrimSuffix(rd, "."+suffix)
}

func (r urlLookalikeDomain) Check(_ context.Context, m *email.Message) []Finding {
	var out []Finding
	for _, l := range m.Links {
		d := destinationOf(m, l)
		if _, isIP := ipHost(d.host); d.host == "" || isIP {
			continue // an IP has no name to imitate; URL_IP_HOST covers it
		}
		h := idnHost(d.host)
		// Compare the Unicode form: xn--pypal-4ve.com is far from paypal.com
		// as text, but "pаypal.com" is one rune away, which is the point.
		rd, err := email.RegisteredDomain(h.unicode)
		if err != nil || ownedByAnyBrand(rd) {
			continue // the real paypal.com, or dhl.de next to dhl.com
		}
		near := func(target, description string) {
			out = append(out, Finding{
				RuleID:      r.ID(),
				Severity:    pb.Severity_SEVERITY_HIGH,
				Description: description,
				Evidence:    fmt.Sprintf("%s ~ %s", idnHost(rd).evidence(), target) + d.via(),
			})
		}
		if target := oneEditTarget(rd); target != "" {
			near(target, "Link domain is one character away from a well-known brand's domain")
			continue
		}
		// Letters from another alphabet that fold to a brand's own domain:
		// "cryptо.com" with a Cyrillic о. crypto.com isn't in lookalikeTargets,
		// and two swapped letters are two edits from any target (#44).
		if folded := foldDomain(rd); folded != rd && ownedByAnyBrand(folded) {
			near(folded, "Link domain spells a well-known brand's domain with letters from another alphabet")
		}
	}
	return out
}

// honestNeighbors are one edit from a brand's domain: ordinary words, and
// Walmart's name in two more countries, near walmart.ca.
var honestNeighbors = map[string]bool{"finance.com": true, "finance.us": true, "walmart.cn": true, "walmart.cl": true}

// oneEditTarget returns the first brand domain one edit from rd, or "".
func oneEditTarget(rd string) string {
	rdLen := utf8.RuneCountInString(rd)
	for _, target := range lookalikeTargets {
		// One edit changes the length by at most one rune, so a pair
		// further apart can't be at distance 1. Checking first keeps a
		// 10,000-byte host from paying for a full levenshtein table per
		// target (Day 4 review finding 8).
		if d := rdLen - utf8.RuneCountInString(target); d < -1 || d > 1 {
			continue
		}
		// The first only: paypal.co is near paypal.com once.
		if levenshtein(rd, target) == 1 && !honestNeighbors[rd] {
			return target
		}
	}
	return ""
}

// ownedByAnyBrand reports whether rd is a real domain of any brand.
func ownedByAnyBrand(rd string) bool {
	for _, b := range brands {
		if b.ownsDomain(rd) {
			return true
		}
	}
	return false
}

// urlBrandInUnrelatedDomain fires on paypal.com.verify-login.net and
// paypal-secure.net: the brand's name is in the host, but the registered
// domain (what someone actually paid for) belongs to someone else.
type urlBrandInUnrelatedDomain struct{}

func (urlBrandInUnrelatedDomain) ID() string { return "URL_BRAND_IN_UNRELATED_DOMAIN" }

func (r urlBrandInUnrelatedDomain) Check(_ context.Context, m *email.Message) []Finding {
	var out []Finding
	for _, l := range m.Links {
		d := destinationOf(m, l)
		if _, isIP := ipHost(d.host); d.host == "" || isIP {
			continue
		}
		rd, err := email.RegisteredDomain(d.host)
		if err != nil {
			continue // "localhost" or a bare suffix: nothing to compare
		}
		name := domainName(rd)
		for _, b := range brands {
			if b.ownsDomain(rd) || !namesBrand(d.host, rd, b) {
				continue
			}
			// amazon.co.uk and paypal.de: the brand name on another suffix is
			// usually the brand's own country site, which brands.go doesn't
			// list. Squats like paypal.co are one edit from paypal.com, so
			// URL_LOOKALIKE_DOMAIN catches those instead.
			if name == b.Name {
				continue
			}
			out = append(out, Finding{
				RuleID:      r.ID(),
				Severity:    pb.Severity_SEVERITY_MEDIUM,
				Description: "Link host contains a well-known brand name, but the domain is not one of that brand's",
				// Brand in the evidence, as in DISPLAY_NAME_BRAND_MISMATCH, so two
				// brands in one host stay two findings after dedupe.
				Evidence: fmt.Sprintf("%s (brand: %s, registered domain: %s)", d.host, b.Name, rd) + d.via(),
			})
		}
	}
	return out
}

// namesBrand reports whether host, whose registered domain is rd, names b.
// crypto.com brings its own ".com", so for it the host's public suffix doesn't
// count, and neither does a "crypto" after a hyphen: my-crypto.com isn't naming
// it, even as my-crypto.com.pages.dev.
func namesBrand(host, rd string, b Brand) bool {
	if strings.Contains(b.Name, ".") {
		host = strings.TrimSuffix(strings.TrimSuffix(host, "."), strings.TrimPrefix(rd, domainName(rd)))
		host = dropOwnSite(host, "-"+b.Name)
	}
	return hostNames(host, b.Name)
}

// dropOwnSite removes each "-crypto.com" that ends host, whose public suffix
// namesBrand has cut: my-crypto.com.pages.dev is my-crypto.com on pages.dev,
// a site's own name. Anywhere else it names crypto.com, as in
// secure-crypto.com-login.net (#44) and secure-crypto.com.login-verify.net,
// where the attacker owns what follows.
func dropOwnSite(host, own string) string {
	var b strings.Builder
	for {
		i := strings.Index(host, own)
		if i < 0 {
			break
		}
		rest := host[i+len(own):]
		b.WriteString(host[:i])
		if rest != "" {
			b.WriteString(own)
		}
		host = rest
	}
	b.WriteString(host)
	return b.String()
}

// hostNames reports whether host has brand as whole words, split on dots and
// hyphens: "paypal-secure" names "paypal", but "startups.com" never names "ups".
func hostNames(host, brand string) bool {
	return strings.Contains("."+strings.ReplaceAll(host, "-", ".")+".", "."+brand+".")
}

// urlShortener fires on links through a URL shortener. The click goes
// somewhere the email doesn't show, and the destination can be changed after
// the mail is sent. LOW: plenty of legitimate mail uses them too.
type urlShortener struct{}

func (urlShortener) ID() string { return "URL_SHORTENER" }

// shorteners are matched on the registered domain, so www.bit.ly counts.
// Ten common public ones; brand-owned shorteners (amzn.to, youtu.be) are left
// out on purpose, since they only lead to the brand's own site.
var shorteners = map[string]bool{
	"bit.ly": true, "t.co": true, "tinyurl.com": true, "goo.gl": true, "ow.ly": true,
	"is.gd": true, "buff.ly": true, "rebrand.ly": true, "cutt.ly": true, "shorturl.at": true,
}

func (r urlShortener) Check(_ context.Context, m *email.Message) []Finding {
	var out []Finding
	for _, l := range m.Links {
		d := destinationOf(m, l)
		rd, err := email.RegisteredDomain(d.host)
		if err != nil || !shorteners[rd] {
			continue
		}
		out = append(out, Finding{
			RuleID:      r.ID(),
			Severity:    pb.Severity_SEVERITY_LOW,
			Description: "Link goes through a URL shortener, which hides the real destination",
			// The full URL: the path is what an analyst would expand.
			Evidence: d.shown() + d.via(),
		})
	}
	return out
}
