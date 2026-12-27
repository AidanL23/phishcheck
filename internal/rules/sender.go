package rules

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/net/publicsuffix"

	pb "github.com/AidanL23/phishcheck/gen/go/phishcheck/v1"
	"github.com/AidanL23/phishcheck/internal/email"
)

// Sender rules: what the From and Reply-To headers claim about who sent the mail.

// replyToMismatch fires when a reply would go to a different organization
// than the one the mail claims to be from: the classic BEC and invoice-fraud setup.
type replyToMismatch struct{}

func (replyToMismatch) ID() string { return "REPLY_TO_MISMATCH" }

func (r replyToMismatch) Check(_ context.Context, m *email.Message) []Finding {
	// An unknown From domain can't be compared; ParseErrors already reports why.
	if m.From == nil || m.From.RegisteredDomain == "" {
		return nil
	}
	var out []Finding
	// Every Reply-To, so a matching first address can't hide a second one.
	for _, rt := range m.ReplyTo {
		// Empty means unknown, and unknown is not evidence of a mismatch.
		if rt.RegisteredDomain == "" || sameDomain(rt.RegisteredDomain, m.From.RegisteredDomain) {
			continue
		}
		out = append(out, Finding{
			RuleID:      r.ID(),
			Severity:    pb.Severity_SEVERITY_MEDIUM,
			Description: "Reply-To goes to a different domain than From, so replies reach someone else",
			Evidence:    fmt.Sprintf("From: %s; Reply-To: %s", clipAddress(m.From.Address), clipAddress(rt.Address)),
		})
	}
	return out
}

// displayNameEmbeddedAddress fires on `"john@paypal.com" <x@evil.net>`: many
// mail clients show only the name, so the reader sees the fake address.
type displayNameEmbeddedAddress struct{}

func (displayNameEmbeddedAddress) ID() string { return "DISPLAY_NAME_EMBEDDED_ADDRESS" }

// embeddedDomain finds "@domain" in a display name. \p{L} so a Unicode domain
// like "@раураl.com" is caught too; the local part isn't needed.
var embeddedDomain = regexp.MustCompile(`@((?:[\p{L}\p{N}-]+\.)+[\p{L}\p{N}-]+)`)

// endingDomain is embeddedDomain at the end of a broken address, as in
// "service@paypal.com.".
var endingDomain = regexp.MustCompile(embeddedDomain.String() + `[\s.]*$`)

func (r displayNameEmbeddedAddress) Check(_ context.Context, m *email.Message) []Finding {
	// Only From: it's the name the reader sees. No real domain, nothing to compare.
	if m.From == nil || m.From.RegisteredDomain == "" {
		return nil
	}
	own := m.From.RegisteredDomain
	if len(otherDomains(m.From.Name, own)) == 0 {
		return nil
	}
	return []Finding{{
		RuleID:      r.ID(),
		Severity:    pb.Severity_SEVERITY_HIGH,
		Description: "Display name contains an email address from a different domain than the real sender",
		Evidence:    fromEvidence(m.From.Name, m.From.Address),
	}}
}

// otherDomains returns the domains of the addresses in name that aren't under
// own, the sender's registered domain.
func otherDomains(name, own string) []string {
	var out []string
	// Fillers read two ways, as for brands: as spaces, "jane@x.com\u3164Smith"
	// is the sender's own address; drawn as nothing, "service@pay\u3164pal.com"
	// is paypal.com, where own with the next word glued on doesn't count
	// (#44 and a review of PR #53).
	spaced := fillerSpaces.Replace(name)
	readings := []string{spaced}
	if spaced != name {
		readings = append(readings, strings.Map(func(r rune) rune {
			if strings.ContainsRune(fillers, r) {
				return -1
			}
			return r
		}, name))
	}
	for _, read := range readings {
		// visible() first, so "john＠paypal.com" (fullwidth @) still matches.
		for _, match := range embeddedDomain.FindAllStringSubmatch(strings.ToLower(visible(read)), -1) {
			claimed, err := email.RegisteredDomain(match[1])
			if err != nil {
				claimed = match[1] // not a registrable domain; compare it as written
			}
			// Same domain is legitimate: Outlook sends "jane@x.com" <jane@x.com>.
			if !sameDomain(claimed, own) && !gluedToOwn(match[1], own) {
				out = append(out, match[1])
			}
		}
	}
	return out
}

// gluedToOwn reports whether domain is own with the next word stuck to it.
// Decoding drops the space between two encoded-words, so an honest "jane@x.com"
// "Smith" reads as jane@x.comSmith. A real top-level domain is never glue:
// paypal.com isn't paypal.co and an "m".
func gluedToOwn(domain, own string) bool {
	_, rest, ok := strings.Cut("."+domain, "."+own)
	if !ok || strings.HasPrefix(rest, ".") {
		return false
	}
	suffix, icann := publicsuffix.PublicSuffix(domain)
	return !icann && !strings.Contains(suffix, ".")
}

// maxNameBytes is how much of a name the disguise checks read. No client shows
// this much, and they would take minutes on a 25 MB name. The plain checks,
// otherDomains and brandsInName, read all of it.
const maxNameBytes = 64 << 10

// shortened cuts a name longer than maxNameBytes. It first reduces each run of
// characters that show no text to one of each kind, or padding could push
// "PаyPal" past the cut while a reader still sees it.
func shortened(name string) string {
	if len(name) <= maxNameBytes {
		return name
	}
	var b strings.Builder
	var kept [textless]bool // the kinds already kept from this run
	for _, r := range name {
		if k := kindOf(r); k == text {
			kept = [textless]bool{}
		} else if kept[k] {
			continue
		} else {
			kept[k] = true
		}
		if b.Len()+utf8.RuneLen(r) > maxNameBytes {
			return dropHalfWord(b.String())
		}
		b.WriteRune(r)
	}
	return b.String()
}

// The kinds of character that shortened tells apart.
const (
	blank = iota
	filler
	hidden
	controlChar
	mark
	textless // the number of kinds above, which show no text of their own
	text
)

func kindOf(r rune) int {
	switch {
	case unicode.IsSpace(r) || r == '\u2800': // the braille blank
		return blank
	case strings.ContainsRune(fillers, r):
		return filler
	case invisible(r):
		return hidden
	case unicode.Is(unicode.Cc, r):
		return controlChar
	case unicode.Is(unicode.M, r):
		return mark
	}
	return text
}

// dropHalfWord removes the word or domain a cut went through: half of one can
// read as another's. Anything longer than a domain can be is kept.
func dropHalfWord(cut string) string {
	const maxDomain = 253
	whole := strings.TrimRightFunc(cut, func(r rune) bool {
		k := kindOf(r)
		return letterOrDigit(r) || r == '.' || r == '-' || k == hidden || k == controlChar || k == mark
	})
	if len(cut)-len(whole) > maxDomain {
		return cut
	}
	return whole
}

// displayNameBrandMismatch fires on `"PayPal Support" <alerts@secure-login.net>`:
// the name claims a brand from brands.go, the address isn't one of its domains.
type displayNameBrandMismatch struct{}

func (displayNameBrandMismatch) ID() string { return "DISPLAY_NAME_BRAND_MISMATCH" }

func (r displayNameBrandMismatch) Check(_ context.Context, m *email.Message) []Finding {
	// An empty RegisteredDomain (an IP literal, or no readable address) still
	// fires, since it can't be the brand's domain.
	if m.From == nil {
		return nil
	}
	// Of an address that can't be read, the domain can still be plain, as in
	// <service @paypal.com>. It counts only for the brand: that mail is broken,
	// not an imitation. With two, which one is meant isn't clear.
	unread := ""
	if found := endingDomain.FindStringSubmatch(strings.ToLower(m.From.Unread)); found != nil && strings.Count(m.From.Unread, "@") == 1 {
		unread, _ = email.RegisteredDomain(found[1]) // "" if it has none
	}
	var out []Finding
	seen := map[string]bool{} // one finding per brand, however many readings name it
	add := func(name string, found []Brand) {
		for _, b := range found {
			if seen[b.Name] || b.ownsDomain(m.From.RegisteredDomain) || unread != "" && b.ownsDomain(unread) {
				continue
			}
			seen[b.Name] = true
			description := "Display name names a well-known brand, but the address is not one of that brand's domains"
			if m.From.Address == "" {
				description = "Display name names a well-known brand, but no sender address could be read to confirm it"
			}
			out = append(out, Finding{
				RuleID:      r.ID(),
				Severity:    pb.Severity_SEVERITY_MEDIUM,
				Description: description,
				// Brand in the evidence: "PayPal via DocuSign" gives two findings,
				// and dedupe would merge them if the evidence were the same.
				Evidence: fmt.Sprintf("%s (brand: %s)", fromEvidence(name, m.From.Address), b.Name),
			})
		}
	}
	add(m.From.Name, brandsInName(m.From.Name))
	name := shortened(m.From.Name)
	words := disguisedWords(name)
	add(name, brandsIn(words))
	add(name, brandsByWord(m, nameWords(name)+words))
	return out
}

// displayNameObfuscated fires on a name written to read one way and compare
// another: "Pay\u200bPal" with a hidden character, or "Pаypal" with a Cyrillic
// а. Some honest names fire too: "SMSка", or a Cyrillic С typed for a C, which
// share a key on Russian keyboards. Alone it scores 10, still CLEAN.
type displayNameObfuscated struct{}

func (displayNameObfuscated) ID() string { return "DISPLAY_NAME_OBFUSCATED" }

func (r displayNameObfuscated) Check(_ context.Context, m *email.Message) []Finding {
	if m.From == nil {
		return nil
	}
	name := shortened(m.From.Name)
	seen := asRead(name)
	plain := foldLookalikes(seen)
	if plain == seen && !splitByInvisible(name) {
		return nil
	}
	return []Finding{{
		RuleID:      r.ID(),
		Severity:    pb.Severity_SEVERITY_MEDIUM,
		Description: "Display name is disguised with invisible characters or lookalike letters from another alphabet",
		// %+q spells out the lookalikes too, which %q prints as they look.
		// Address first, so clipping a long disguise doesn't cut it off.
		// Cut: a disguised name can be 64 KB, and %+q spells it out longer.
		Evidence: fmt.Sprintf("<%s> reads as %q, spelled %+q", shownAddress(m.From.Address), cut(plain), cut(name)),
	}}
}

// senderNoTLD fires on a From or Reply-To such as no-reply@teuiokskhhxkpq:
// a single label can't be a sender on the internet. The DNS rules skip these,
// having no registered domain to look up. LOW: internal hosts send as
// root@localhost. HIGH for a From when the mail also leads out of the reader's
// company (#71), which a copier's or a server's rarely does.
type senderNoTLD struct{}

func (senderNoTLD) ID() string { return "SENDER_DOMAIN_NO_TLD" }

func (r senderNoTLD) Check(_ context.Context, m *email.Message) []Finding {
	var out []Finding
	check := func(header string, a *email.Address, severity pb.Severity) {
		// "[" is an IP literal, which has no TLD by design.
		if a == nil || a.Domain == "" || strings.Contains(a.Domain, ".") || strings.HasPrefix(a.Domain, "[") {
			return
		}
		out = append(out, Finding{
			RuleID:      r.ID(),
			Severity:    severity,
			Description: "Sender address has a domain with no top-level domain, which cannot exist on the internet",
			Evidence:    fmt.Sprintf("%s: %q", header, clipAddress(a.Address)),
		})
	}
	from := pb.Severity_SEVERITY_LOW
	if linksOutside(m) {
		from = pb.Severity_SEVERITY_HIGH
	}
	check("From", m.From, from)
	for _, rt := range m.ReplyTo {
		check("Reply-To", rt, pb.Severity_SEVERITY_LOW)
	}
	return out
}

// senderUnreadable fires on a From that holds no address, such as
// "Blast <>" or <noreply@theskimm,com>, in a mail with a link to click (#71).
// Every rule about the sender's domain is blind to it, and honest software
// writes a valid From. HIGH: alone it reaches SUSPICIOUS.
type senderUnreadable struct{}

func (senderUnreadable) ID() string { return "SENDER_ADDRESS_UNREADABLE" }

func (r senderUnreadable) Check(_ context.Context, m *email.Message) []Finding {
	evidence := "no From header"
	if m.From != nil {
		if m.From.Address != "" || email.IsExchangeAddress(m.From.Unread) {
			return nil
		}
		evidence = "From: " + quoteClip(m.From.Raw)
	}
	if !linksOutside(m) {
		return nil
	}
	return []Finding{{
		RuleID:      r.ID(),
		Severity:    pb.Severity_SEVERITY_HIGH,
		Description: "The mail has no From address that can be read, so nothing shows who sent it",
		Evidence:    evidence,
	}}
}

// linksOutside reports whether the mail has a link to click that leads to a
// public site outside the company it is addressed to. A server's alert links
// to an intranet host, an IP address or the company's own site.
func linksOutside(m *email.Message) bool {
	return slices.ContainsFunc(m.Links, func(l email.Link) bool {
		if l.Source == email.SourceHTMLImg {
			return false
		}
		host := destinationOf(m, l).host
		if _, isIP := ipHost(host); isIP {
			return false
		}
		site, ok := claimedSite(host)
		if !ok {
			// A shared host such as s3.amazonaws.com is on the Public Suffix
			// List itself. The rest is no public site: backup1.contoso.local.
			suffix, icann := publicsuffix.PublicSuffix(host)
			return !icann && suffix == host && strings.Contains(host, ".")
		}
		if linkGateways[site] {
			return false // it may lead back into the company
		}
		if mailboxProvider(site) {
			return true // no one's company, and some host anyone's pages
		}
		// Every recipient, or the sender could add one on the link's site.
		return (len(m.Recipients) == 0 || slices.ContainsFunc(m.Recipients, func(to string) bool { return !atCompany(to, site) }))
	})
}

// atCompany reports whether an address is on a registered domain or below it,
// or an Exchange one, which only a company's own server uses.
func atCompany(address, registered string) bool {
	if email.IsExchangeAddress(address) {
		return true
	}
	_, domain, _ := strings.Cut(address, "@")
	rd, err := email.RegisteredDomain(domain)
	return err == nil && sameDomain(rd, registered)
}

// senderDefaultTenant fires on a From address on *.onmicrosoft.com, the
// domain Microsoft 365 gives a tenant when it is created (#17). Organizations
// send external mail from their own verified domain; throwaway tenants send
// from the default one. HIGH: alone it reaches SUSPICIOUS, not
// LIKELY_PHISHING. From only: Return-Path is #18's rule.
type senderDefaultTenant struct{}

func (senderDefaultTenant) ID() string { return "SENDER_DEFAULT_TENANT_DOMAIN" }

func (r senderDefaultTenant) Check(_ context.Context, m *email.Message) []Finding {
	// RegisteredDomain is lowercased, and is onmicrosoft.com for every tenant
	// name, including x.mail.onmicrosoft.com.
	if m.From == nil || m.From.RegisteredDomain != "onmicrosoft.com" {
		return nil
	}
	return []Finding{{
		RuleID:      r.ID(),
		Severity:    pb.Severity_SEVERITY_HIGH,
		Description: "Sender uses a Microsoft 365 default tenant domain instead of an organization's own domain",
		Evidence:    fmt.Sprintf("From: %q", clipAddress(m.From.Address)),
	}}
}

// returnPathMismatch fires when the envelope sender (Return-Path) is on a
// different registered domain than From (#18). Bulk mail services do this on
// purpose with bounce domains (amazonses.com, sendgrid.net), and so do
// phishing kits sending through them, so it is LOW: evidence that adds up
// with other findings, not a verdict on its own.
type returnPathMismatch struct{}

func (returnPathMismatch) ID() string { return "RETURN_PATH_MISMATCH" }

func (r returnPathMismatch) Check(_ context.Context, m *email.Message) []Finding {
	// Empty RegisteredDomain means unknown, never a match or a mismatch.
	if m.From == nil || m.ReturnPath == nil || m.From.RegisteredDomain == "" ||
		m.ReturnPath.RegisteredDomain == "" || sameDomain(m.From.RegisteredDomain, m.ReturnPath.RegisteredDomain) {
		return nil
	}
	return []Finding{{
		RuleID:      r.ID(),
		Severity:    pb.Severity_SEVERITY_LOW,
		Description: "Return-Path, where bounces go, is on a different domain than From",
		Evidence:    fmt.Sprintf("From domain %q, Return-Path domain %q", clipAddress(m.From.Domain), clipAddress(m.ReturnPath.Domain)),
	}}
}

// sameDomain reports whether a and b are one domain, written in Unicode or
// as punycode: bücher.de is xn--bcher-kva.de.
func sameDomain(a, b string) bool {
	if a == b {
		return true
	}
	// Two plain domains have one spelling each. Most are, and converting
	// every word of a huge link text is slow.
	plain := func(s string) bool { return isASCII(s) && !strings.Contains(s, "xn--") }
	return !(plain(a) && plain(b)) && idnHost(a).ascii == idnHost(b).ascii
}

// fromEvidence shows a reading of From as `"Name" <address>`. %q escapes control and
// invisible characters, so a zero-width space shows up as \u200b instead of
// hiding the trick from the analyst. Both are cut first: the brand rule calls
// this once per brand, and a 17 MB name quoted in full each time held
// hundreds of MB (#46). The cut also keeps the address and "(brand: ...)"
// in the report, which analyze's 2 KB cut would drop after a long name.
func fromEvidence(name, address string) string {
	return fmt.Sprintf("%s <%s>", quoteClip(name), shownAddress(address))
}

// shownAddress is a From address for evidence. PARSE_ERROR quotes the header
// of one that can't be read.
func shownAddress(address string) string {
	if address == "" {
		return "address unreadable"
	}
	return clipAddress(address)
}
