package rules

import (
	"context"
	"fmt"
	"iter"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"golang.org/x/net/publicsuffix"

	pb "github.com/AidanL23/phishcheck/gen/go/phishcheck/v1"
	"github.com/AidanL23/phishcheck/internal/email"
)

// Link rules: what the URLs in the body say about where a click really goes.
// Every rule reads m.Links only. Nothing is fetched or resolved.

// destination is where a click on a link ends up: the link as written, or the
// URL a Safe Links, ClickTime or Proofpoint gateway sends it on to. The host
// rules judge this, since the gateway's own domain says nothing about the link.
type destination struct {
	href, host string
	gateway    string // the wrapper's host; "" if the link isn't wrapped
}

func destinationOf(m *email.Message, l email.Link) destination {
	target, host, ok := m.Unwrap(l.Href)
	if !ok {
		return destination{href: l.Href, host: l.Host}
	}
	return destination{href: target, host: host, gateway: l.Host}
}

// maxTargetBytes is how much of a URL evidence shows: half of the report's
// evidence limit, so the gateway or note after it is never cut off. Rules
// build evidence before analyze cuts it, so without this cut a 17 MB href
// would be copied whole by every rule that fires on it (#46).
const maxTargetBytes = 1024

// shown is the URL as evidence spells it.
func (d destination) shown() string {
	return email.Clip(d.href, maxTargetBytes)
}

// via ends the evidence of a wrapped link by naming the gateway. The host and
// not the whole wrapper URL, which differs for every recipient and would stop
// repeats of one destination from being merged. The report's urls has it.
func (d destination) via() string {
	if d.gateway == "" {
		return ""
	}
	return " (via " + d.gateway + ")"
}

// linkTextMismatch fires on <a href="http://evil.net/x">https://www.paypal.com/</a>:
// the reader sees one site, and the click goes to another.
type linkTextMismatch struct{}

func (linkTextMismatch) ID() string { return "LINK_TEXT_MISMATCH" }

// domainWords yields the domain-shaped words in anchor text: "paypal.com",
// "www.paypal.com" inside "https://www.paypal.com/login", and IPv4 such as
// "185.220.101.4". A word is two or more labels of letters, digits and
// hyphens joined by single dots, so it stops at "/", ":" and "@", and a URL
// or an email address in the text gives just its host. Letters in any
// script, so Unicode lookalikes are caught too. It finds what the regexp
// (?:[\p{L}\p{N}-]+\.)+[\p{L}\p{N}-]+ finds, several times faster: padding
// no longer stops the scan early, so a 9 MB anchor is read to the end.
func domainWords(s string) iter.Seq[string] {
	return func(yield func(string) bool) {
		start := -1      // the current word's first byte, or -1
		dots := 0        // dots after a label in the current word
		lastDot := 0     // where the last of them is
		inLabel := false // the current label has a character
		// flush yields the word ending at end, if it has two labels.
		flush := func(end int) bool {
			ok := true
			switch {
			case start < 0:
			case inLabel && dots >= 1:
				ok = yield(s[start:end])
			case !inLabel && dots >= 2:
				ok = yield(s[start:lastDot]) // "a.b." gives "a.b"
			}
			start, dots, inLabel = -1, 0, false
			return ok
		}
		for i, r := range s {
			switch {
			case r == '-' || unicode.IsLetter(r) || unicode.IsNumber(r):
				if start < 0 {
					start = i
				}
				inLabel = true
			case r == '.' && inLabel:
				dots, lastDot, inLabel = dots+1, i, false
			default: // a separator, or a dot that follows a dot
				if !flush(i) {
					return
				}
			}
		}
		flush(len(s))
	}
}

// maxTextDomains caps the distinct words per anchor that name another site,
// which are the slow ones to check. Real anchor text names one or two
// domains; a wall of them is an attempt to slow the rules down. Words naming the link's own site
// don't count, or 20 of them, hidden with CSS, would hide the one that matters.
// More than 20 other sites is High even on a verified sender's own link, as on
// main, so that padding can't hide a brand behind the cap either.
const maxTextDomains = 20

func (r linkTextMismatch) Check(_ context.Context, m *email.Message) []Finding {
	var out []Finding
	// Marketing mail goes through the sender's own click tracker, with text
	// naming a related site: a rewards site, the card's issuing bank. When
	// the click lands on the From domain and DMARC proves the sender owns
	// it, the mismatch is reported as LOW, unless the text names a listed
	// brand. Attackers pass DMARC for their own domains too, so a brand
	// lure stays HIGH, and LOW still adds to other findings (#52).
	senderSite := ""
	if m.From != nil && TrustedDMARCPass(m) {
		senderSite = m.From.RegisteredDomain // "" when unknown, so it never matches
	}
	for _, l := range m.Links {
		// Text is set only for <a>. No Host means mailto:, cid:, relative or
		// unparseable: there's no real site to compare against.
		if l.Text == "" || l.Host == "" {
			continue
		}
		// The sites this text may honestly name: where the href's host is and,
		// for a gateway link (see email.Unwrap), where the gateway sends the click.
		// Text naming either is fine, so this only removes findings and can
		// never add one that fired before.
		sites := []string{siteOf(l.Host)}
		target, targetHost, wrapped := m.Unwrap(l.Href)
		if wrapped {
			sites = append(sites, siteOf(targetHost))
		}
		// The last site is where the click lands: the destination when wrapped.
		landing := sites[len(sites)-1]
		ownSite := senderSite != "" && sameDomain(landing, senderSite)
		tracked := senderSite != "" && (clickTrackers[landing] || linkGateways[landing])
		shown := l.Text
		mismatch, brand := claimsOtherSite(l.Text, sites, ownSite || tracked)
		// A brand's own domain can be split across blocks (see gluedBrand),
		// which also makes a LOW finding HIGH.
		if !brand && gluedBrand(l.Glued, sites) {
			mismatch, brand, shown = true, true, l.Glued
		}
		if !mismatch {
			continue
		}
		// %q, as in fromEvidence, so a hidden character in the text shows
		// as \u200b instead of hiding the trick. Clipped: text can be long.
		// The host comes first: a long text or gateway link would push it out
		// of the line the text report prints.
		landingHost := l.Host
		if wrapped {
			landingHost = targetHost
		}
		evidence := fmt.Sprintf("goes to %s; text=%s href=%s", clipAddress(landingHost), quoteClip(shown), email.Clip(l.Href, maxTargetBytes))
		if wrapped {
			// Show both: the gateway link as sent and where it really goes.
			evidence += fmt.Sprintf(" (unwrapped: %s)", email.Clip(target, email.MaxURLBytes))
		}
		f := Finding{
			RuleID:      r.ID(),
			Severity:    pb.Severity_SEVERITY_HIGH,
			Description: "Link text shows one site, but the link goes to a different one",
			Evidence:    evidence,
		}
		switch {
		case brand:
		case ownSite:
			f.Severity = pb.Severity_SEVERITY_LOW
			f.Description = "Link text shows another site, but the link goes to the sender's own DMARC-verified domain"
		case tracked:
			f.Severity = pb.Severity_SEVERITY_LOW
			f.Description = "Link text shows another site, but the link goes through a mail service's click tracker and the sender is DMARC-verified"
		}
		out = append(out, f)
	}
	return out
}

// clickTrackers are the registered domains that common mail services rewrite
// links to (#74). Where such a link leads can't
// be read from it, so it only makes a proven sender's finding milder.
var clickTrackers = map[string]bool{
	"list-manage.com": true, "mandrillapp.com": true, // Mailchimp
	"sendgrid.net": true,                       // Twilio SendGrid
	"awstrack.me":  true,                       // Amazon SES
	"sendibt2.com": true, "sendibt3.com": true, // Brevo
	"rs6.net":     true,                                                                   // Constant Contact
	"klclick.com": true, "klclick1.com": true, "klclick2.com": true, "klclick3.com": true, // Klaviyo
	"cmail19.com": true, "cmail20.com": true, "createsend1.com": true, // Campaign Monitor
	"hubspotlinks.com": true, // HubSpot
	"exct.net":         true, // Salesforce
	"mjt.lu":           true, // Mailjet
}

// linkGateways are the same for the gateways that check links for the company
// receiving the mail: Mimecast's and Barracuda's.
var linkGateways = map[string]bool{"mimecast.com": true, "mimecastprotect.com": true, "cudasvc.com": true}

// claimsOtherSite reports whether text names a site other than sites, and,
// with checkBrand, whether any such site names a listed brand other than
// the one that owns the last site, where the click lands. Without
// checkBrand it stops at the first: one finding per link, and a second domain
// wouldn't change the verdict.
func claimsOtherSite(text string, sites []string, checkBrand bool) (mismatch, brand bool) {
	// visible() first, so "ｐａｙｐａｌ．ｃｏｍ" (fullwidth) and
	// "pay\u200bpal.com" (zero-width space) read as the reader sees them.
	read := strings.ToLower(visible(text))
	if strings.ContainsAny(text, fillers) {
		// Also with fillers as the gaps they draw: "paypal.com\u3164Login"
		// is otherwise one word that ends in no real suffix (#44).
		read += " " + strings.ToLower(visible(fillerSpaces.Replace(text)))
	}
	// Words naming another site, each once: a repeat, or the same word in
	// the second reading, says nothing new (review of PR #53).
	var seen []string
	notFiles := siteText.MatchString(read)
	for word := range domainWords(read) {
		if !notFiles && fileName(word) {
			continue
		}
		claimed, ok := claimedSite(word)
		// Same site is legitimate: "www.paypal.com" linking to click.paypal.com.
		if !ok || slices.ContainsFunc(sites, func(s string) bool { return sameDomain(s, claimed) }) || slices.Contains(seen, word) {
			continue
		}
		if len(seen) == maxTextDomains {
			return true, checkBrand
		}
		seen = append(seen, word)
		mismatch = true
		if !checkBrand {
			return true, false
		}
		// Another domain of the brand that owns the sender's site is the
		// sender itself: mercadolivre.com.br in mail from mercadopago.com.
		if sameBrand(claimed, sites[len(sites)-1]) {
			continue
		}
		if namesAnyBrand(strings.TrimSuffix(word, "."), claimed) {
			return true, true
		}
	}
	return mismatch, false
}

// siteText is what a web or email address has and a file name doesn't: a path,
// an "@" or a port.
var siteText = regexp.MustCompile(`[/@]|\pL:\d`)

// fileName reports whether word, a domain-shaped word in link text, reads as a
// file: "backup.zip", "README.md" (#72). These endings are also top-level
// domains, but few sites use them. .pl and .rs are left out, as Poland and
// Serbia have many. With a second dot it counts as a site ("www.evil.zip"),
// and so does text with siteText in it.
func fileName(word string) bool {
	name, ext, _ := strings.Cut(word, ".")
	return name != "" && slices.Contains([]string{"zip", "mov", "cab", "md", "py", "sh", "tf"}, ext)
}

// gluedBrand reports whether text, read with no gap at any block tag, names a
// listed brand's own domain, also in lookalike letters: "www.payp</div><div>
// al.com". No other domain counts, because glued sentences look like one:
// "shipped.</div><div>UPS" is not a link to shipped.ups. The domain that owns
// the link, last in sites, is no lure.
func gluedBrand(text string, sites []string) bool {
	for word := range domainWords(foldDomain(strings.ToLower(visible(text)))) {
		claimed, ok := claimedSite(word)
		if ok && brandDomain(claimed) && !slices.Contains(sites, claimed) && !sameBrand(claimed, sites[len(sites)-1]) {
			return true
		}
	}
	return false
}

// brandDomain reports whether rd is in a listed brand's Domains.
func brandDomain(rd string) bool {
	return slices.ContainsFunc(brands, func(b Brand) bool {
		return slices.ContainsFunc(b.Domains, func(d string) bool { return domainMatch(d, rd) })
	})
}

// namesAnyBrand reports whether a domain in link text, whose registered domain
// is rd, is or imitates a listed brand's: the brand's own, one edit away,
// spelled with lookalike letters, or carrying its name (paypal-secure.com).
// The same tests URL_LOOKALIKE_DOMAIN and URL_BRAND_IN_UNRELATED_DOMAIN apply
// to a link's host.
func namesAnyBrand(host, rd string) bool {
	if ownedByAnyBrand(rd) {
		return true
	}
	// The Unicode form, as URL_LOOKALIKE_DOMAIN compares: text can spell
	// "xn--pypal-4ve.com", and claimedSite returns that form for "pаypal.com".
	host, rd = idnHost(host).unicode, idnHost(rd).unicode
	if oneEditTarget(rd) != "" {
		return true
	}
	if folded := foldDomain(rd); folded != rd && ownedByAnyBrand(folded) {
		return true
	}
	for _, b := range brands {
		if namesBrand(host, rd, b) {
			return true
		}
	}
	return false
}

// sameBrand reports whether one listed brand owns both registered domains.
func sameBrand(a, b string) bool {
	return slices.ContainsFunc(brands, func(br Brand) bool { return br.ownsDomain(a) && br.ownsDomain(b) })
}

// siteOf returns what to compare a link's host on: the IP for an IP host
// (including forms like 3105179652), else the registered domain, else the
// host as written ("localhost", or something the Public Suffix List rejects).
func siteOf(host string) string {
	if ip, ok := ipHost(host); ok {
		return ip.String()
	}
	if rd, err := email.RegisteredDomain(host); err == nil {
		return rd
	}
	return host
}

// claimedSite is siteOf for a word in anchor text, with one extra check:
// the word must end in a real public suffix. Without it, "invoice.pdf" and
// "v1.2" look like domains (the library treats any unknown TLD as valid),
// and every attachment-style link text would fire. ok is false for those.
//
// An IP counts only in full four-part form. A browser's address bar takes
// "3.9" as 3.0.0.9, but a reader sees a number: "Rated 3.9", "$15.50" (#50).
func claimedSite(word string) (site string, ok bool) {
	word = strings.TrimSuffix(word, ".")
	// Any other number, such as 3.9 or 3.14159, ends in a label no public
	// suffix has, so the check below rejects it, without the cost of parsing it.
	if strings.Count(word, ".") == 3 {
		if ip, ok := ipHost(word); ok {
			return ip.String(), true
		}
	}
	// icann is false for both private suffixes (github.io) and made-up TLDs
	// (pdf). Only made-up TLDs come back as one label with no dot.
	suffix, icann := publicsuffix.PublicSuffix(word)
	if !icann && !strings.Contains(suffix, ".") {
		return "", false
	}
	rd, err := email.RegisteredDomain(word)
	if err != nil {
		return "", false // a bare suffix like "co.uk" names no one
	}
	return rd, true
}

// urlIPHost fires on http://185.220.101.4/login: legitimate senders link to
// names, and a raw IP dodges domain blocklists and reputation checks.
type urlIPHost struct{}

func (urlIPHost) ID() string { return "URL_IP_HOST" }

func (r urlIPHost) Check(_ context.Context, m *email.Message) []Finding {
	var out []Finding
	for _, l := range m.Links {
		d := destinationOf(m, l)
		ip, ok := ipHost(d.host)
		if !ok {
			continue
		}
		evidence := d.shown()
		// Spell out obfuscated forms: an analyst can't tell that
		// http://3105179652/ is an IP, let alone which one.
		if written := writtenHost(d.href); ip.String() != written {
			evidence = fmt.Sprintf("%s (browsers read host %s as %s)", evidence, written, ip)
		}
		out = append(out, Finding{
			RuleID:      r.ID(),
			Severity:    pb.Severity_SEVERITY_HIGH,
			Description: "Link points at a raw IP address instead of a domain name",
			Evidence:    evidence + d.via(),
		})
	}
	return out
}

// writtenHost is href's host as the email spells it, lowercased and without a
// trailing dot, but not folded as Link.Host is.
func writtenHost(href string) string {
	u, err := email.ParseURL(href)
	if err != nil {
		return "" // can't happen: the rule got an IP from this URL's host
	}
	return strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
}

// ipHost reports whether host is an IP address, the way a browser reads it.
// Host comes from url.Hostname(), so IPv6 brackets are already gone.
func ipHost(host string) (netip.Addr, bool) {
	if host == "" {
		return netip.Addr{}, false
	}
	// netip, not net.ParseIP: it also accepts an IPv6 zone ("fe80::1%eth0").
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip, true
	}
	return webIPv4(host)
}

// webIPv4 parses the IPv4 forms browsers accept but net.ParseIP rejects, as
// the WHATWG URL standard defines them: one to four parts, each decimal, hex
// (0x) or octal (leading 0), with the last part filling the remaining bytes.
// So 3105179652, 0xb9.0xdc.0x65.04 and 0271.0334.0145.04 all reach
// 185.220.101.4 when clicked. Phishing kits use these to hide the IP.
func webIPv4(host string) (netip.Addr, bool) {
	parts := strings.Split(strings.TrimSuffix(host, "."), ".")
	if len(parts) > 4 {
		return netip.Addr{}, false
	}
	var n uint64
	for i, p := range parts {
		v, ok := ipv4Number(p)
		if !ok {
			return netip.Addr{}, false // "paypal.com" ends up here and is rejected
		}
		if i < len(parts)-1 {
			if v > 255 {
				return netip.Addr{}, false // browsers reject the URL; not an IP
			}
			n = n<<8 | v
			continue
		}
		// The last part fills the bytes left: 1.2.3 is 1.2.0.3, 1.2 is 1.0.0.2.
		bits := uint(8 * (5 - len(parts)))
		if v >= 1<<bits {
			return netip.Addr{}, false
		}
		n = n<<bits | v
	}
	return netip.AddrFrom4([4]byte{byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)}), true
}

// ipv4Number parses one part of a browser-style IPv4 address. It doesn't use
// ParseUint's base 0, which would also accept 0b101 and 1_000; browsers don't.
func ipv4Number(s string) (uint64, bool) {
	base := 10
	switch {
	case s == "0x" || s == "0X":
		return 0, true // the standard reads a bare 0x as zero
	case strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X"):
		s, base = s[2:], 16
	case len(s) > 1 && s[0] == '0':
		s, base = s[1:], 8
	}
	if s == "" {
		return 0, false // an empty part, as in "1..2"
	}
	v, err := strconv.ParseUint(s, base, 32)
	return v, err == nil
}

// urlCredentialsInURL fires on http://paypal.com@evil.net/: everything before
// the @ is a username, so the browser goes to evil.net while the reader sees
// paypal.com at the start of the link.
type urlCredentialsInURL struct{}

func (urlCredentialsInURL) ID() string { return "URL_CREDENTIALS_IN_URL" }

func (r urlCredentialsInURL) Check(_ context.Context, m *email.Message) []Finding {
	var out []Finding
	for _, l := range m.Links {
		d := destinationOf(m, l)
		if d.gateway != "" {
			// A username on the wrapper itself fools the reader too.
			out = r.appendFinding(out, destination{href: l.Href, host: l.Host})
		}
		out = r.appendFinding(out, d)
	}
	return out
}

// appendFinding adds a finding to out if d's URL has a username.
func (r urlCredentialsInURL) appendFinding(out []Finding, d destination) []Finding {
	if d.host == "" {
		return out // unparseable or no authority; PARSE_ERROR already covers it
	}
	// Only Host is kept, so parse again. It can't fail here: the host came
	// from this same ParseURL call.
	u, err := email.ParseURL(d.href)
	// String() == "" skips http://@evil.net/: an empty username fools no one.
	if err != nil || u.User == nil || u.User.String() == "" {
		return out
	}
	return append(out, Finding{
		RuleID:      r.ID(),
		Severity:    pb.Severity_SEVERITY_MEDIUM,
		Description: "Link has a username before @, so the real destination is the host after it",
		// Username() is decoded, so user%40paypal.com shows as user@paypal.com.
		// %q escapes anything hidden in it. The password, if any, stays in the
		// URL rather than being repeated.
		Evidence: fmt.Sprintf("real host: %s, before @: %s; %s", clipAddress(d.host), quoteClip(u.User.Username()), d.shown()) + d.via(),
	})
}

// quoteClip quotes s for evidence and cuts it at 200 bytes, so one huge
// anchor can't swamp the report. %q also escapes any bytes the cut splits.
func quoteClip(s string) string {
	return fmt.Sprintf("%q", cut(s))
}

// cut is quoteClip's cut without the quoting, for evidence that quotes
// another way (%+q). The caller must quote the result: the cut can split a
// UTF-8 character.
func cut(s string) string {
	const limit = 200
	if len(s) > limit {
		s = s[:limit] + "..."
	}
	return s
}

// maxAddressBytes is the longest address SMTP allows (RFC 5321 §4.5.3.1.3).
// Evidence cuts an address or a domain here, which only changes a crafted
// one. Rules build evidence before analyze cuts it to 2 KB, so without this
// a 17 MB address would be copied once per finding (#46).
const maxAddressBytes = 254

// clipAddress cuts an address or domain for evidence.
func clipAddress(s string) string {
	return email.Clip(s, maxAddressBytes)
}
