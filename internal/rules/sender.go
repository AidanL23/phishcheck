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
		if rt.RegisteredDomain == "" || rt.RegisteredDomain == m.From.RegisteredDomain {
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

func (r displayNameEmbeddedAddress) Check(_ context.Context, m *email.Message) []Finding {
	// Only From: it's the name the reader sees. No real domain, nothing to compare.
	if m.From == nil || m.From.RegisteredDomain == "" {
		return nil
	}
	own := m.From.RegisteredDomain
	name := m.From.StdName
	fires := len(otherDomains(name, own)) > 0
	if !fires && m.From.Name != name {
		name = shortened(m.From.Name)
		// Decoding drops the space between two encoded-words, so a quoted
		// "jane@x.com" "Acme.Inc" reads as an address at x.comAcme.Inc, and
		// .inc is a real TLD. A domain that holds own only because of that
		// doesn't count (#44); "support@paypal" ".com" still does, and so
		// does "a@x.com" ".paypal.com", where a new label follows own. So
		// does "alerts@x.co" "m": the join makes the real TLD com, and the
		// reader sees alerts@x.com (review of PR #53).
		spaced := otherDomains(shortened(email.SpacedName(m.From.StdName)), own)
		fires = slices.ContainsFunc(otherDomains(name, own), func(d string) bool {
			_, rest, ok := strings.Cut("."+d, "."+own)
			glued, _, _ := strings.Cut(rest, ".")
			_, realTLD := publicsuffix.PublicSuffix(own[strings.LastIndexByte(own, '.')+1:] + glued)
			joinedToOwn := ok && !strings.HasPrefix(rest, ".") && !realTLD && !slices.Contains(spaced, d)
			return !gluedToOwn(d, own) && !joinedToOwn
		})
	}
	if !fires {
		return nil
	}
	return []Finding{{
		RuleID:      r.ID(),
		Severity:    pb.Severity_SEVERITY_HIGH,
		Description: "Display name contains an email address from a different domain than the real sender",
		Evidence:    fromEvidence(name, m.From.Address),
	}}
}

// otherDomains returns the domains of the addresses in name that aren't under
// own, the sender's registered domain.
func otherDomains(name, own string) []string {
	var out []string
	// visible() first, so "john＠paypal.com" (fullwidth @) still matches.
	// Fillers as spaces: "jane@x.com\u3164Smith" is the sender's own address.
	for _, match := range embeddedDomain.FindAllStringSubmatch(strings.ToLower(visible(fillerSpaces.Replace(name))), -1) {
		claimed, err := email.RegisteredDomain(match[1])
		if err != nil {
			claimed = match[1] // not a registrable domain; compare it as written
		}
		// Same domain is legitimate: Outlook sends "jane@x.com" <jane@x.com>.
		if claimed != own {
			out = append(out, match[1])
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

// nameReadings returns a's name as the disguise checks read it: one reading, or
// more if the encoding is malformed, since clients then show different names.
func nameReadings(a *email.Address) []string {
	out := []string{shortened(a.Name)}
	if a.StdName != a.Name {
		out = append(out, shortened(a.StdName))
	}
	if a.CutName != "" {
		out = append(out, shortened(a.CutName))
	}
	return out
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
	// Address == "" means From failed to parse: there's no real sender to judge.
	// An empty RegisteredDomain (e.g. an IP literal) still fires, since it
	// can't be the brand's domain.
	if m.From == nil || m.From.Address == "" {
		return nil
	}
	var out []Finding
	seen := map[string]bool{} // one finding per brand, however many readings name it
	add := func(name string, found []Brand) {
		for _, b := range found {
			if seen[b.Name] || b.ownsDomain(m.From.RegisteredDomain) {
				continue
			}
			seen[b.Name] = true
			out = append(out, Finding{
				RuleID:      r.ID(),
				Severity:    pb.Severity_SEVERITY_MEDIUM,
				Description: "Display name names a well-known brand, but the address is not one of that brand's domains",
				// Brand in the evidence: "PayPal via DocuSign" gives two findings,
				// and dedupe would merge them if the evidence were the same.
				Evidence: fmt.Sprintf("%s (brand: %s)", fromEvidence(name, m.From.Address), b.Name),
			})
		}
	}
	add(m.From.StdName, brandsInName(m.From.StdName))
	if m.From.Name != m.From.StdName {
		// The decoded name too: in quotes, StdName is still encoded, and an
		// unassigned character such as U+2065 is a word gap only here (#44).
		add(m.From.Name, brandsInName(m.From.Name))
	}
	if m.From.CutName != "" {
		add(m.From.CutName, brandsInName(m.From.CutName))
	}
	for _, name := range nameReadings(m.From) {
		add(name, disguisedBrands(name))
	}
	return out
}

// displayNameObfuscated fires on a name written to read one way and compare
// another: "Pay\u200bPal" with a hidden character, or "Pаypal" with a Cyrillic
// а. Some honest names fire too: "SMSка", or a Cyrillic С typed for a C, which
// share a key on Russian keyboards. Alone it scores 10, still CLEAN.
type displayNameObfuscated struct{}

func (displayNameObfuscated) ID() string { return "DISPLAY_NAME_OBFUSCATED" }

func (r displayNameObfuscated) Check(_ context.Context, m *email.Message) []Finding {
	if m.From == nil || m.From.Address == "" {
		return nil
	}
	for _, name := range nameReadings(m.From) {
		seen := asRead(name)
		plain := foldLookalikes(seen)
		if plain == seen && !splitByInvisible(name) {
			continue
		}
		return []Finding{{
			RuleID:      r.ID(),
			Severity:    pb.Severity_SEVERITY_MEDIUM,
			Description: "Display name is disguised with invisible characters or lookalike letters from another alphabet",
			// %+q spells out the lookalikes too, which %q prints as they look.
			// Address first, so clipping a long disguise doesn't cut it off.
			// Cut: a disguised name can be 64 KB, and %+q spells it out longer.
			Evidence: fmt.Sprintf("<%s> reads as %q, spelled %+q", clipAddress(m.From.Address), cut(plain), cut(name)),
		}}
	}
	return nil
}

// senderNoTLD fires on a From or Reply-To such as no-reply@teuiokskhhxkpq:
// a single label can't be a sender on the internet. The DNS rules skip these,
// having no registered domain to look up. LOW: internal hosts send as
// root@localhost.
type senderNoTLD struct{}

func (senderNoTLD) ID() string { return "SENDER_DOMAIN_NO_TLD" }

func (r senderNoTLD) Check(_ context.Context, m *email.Message) []Finding {
	var out []Finding
	check := func(header string, a *email.Address) {
		// "[" is an IP literal, which has no TLD by design.
		if a == nil || a.Domain == "" || strings.Contains(a.Domain, ".") || strings.HasPrefix(a.Domain, "[") {
			return
		}
		out = append(out, Finding{
			RuleID:      r.ID(),
			Severity:    pb.Severity_SEVERITY_LOW,
			Description: "Sender address has a domain with no top-level domain, which cannot exist on the internet",
			Evidence:    fmt.Sprintf("%s: %q", header, clipAddress(a.Address)),
		})
	}
	check("From", m.From)
	for _, rt := range m.ReplyTo {
		check("Reply-To", rt)
	}
	return out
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
	return idnHost(a).ascii == idnHost(b).ascii
}

// fromEvidence shows a reading of From as `"Name" <address>`. %q escapes control and
// invisible characters, so a zero-width space shows up as \u200b instead of
// hiding the trick from the analyst. Both are cut first: the brand rule calls
// this once per brand, and a 17 MB name quoted in full each time held
// hundreds of MB (#46). The cut also keeps the address and "(brand: ...)"
// in the report, which analyze's 2 KB cut would drop after a long name.
func fromEvidence(name, address string) string {
	return fmt.Sprintf("%s <%s>", quoteClip(name), clipAddress(address))
}
