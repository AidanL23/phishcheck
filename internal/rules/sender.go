package rules

import (
	"context"
	"fmt"
	"regexp"
	"strings"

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
			Evidence:    fmt.Sprintf("From: %s; Reply-To: %s", m.From.Address, rt.Address),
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
	if m.From == nil || m.From.Name == "" || m.From.RegisteredDomain == "" {
		return nil
	}
	var out []Finding
	// visible() first, so "john＠paypal.com" (fullwidth @) still matches.
	for _, match := range embeddedDomain.FindAllStringSubmatch(strings.ToLower(visible(m.From.Name)), -1) {
		claimed, err := email.RegisteredDomain(match[1])
		if err != nil {
			claimed = match[1] // not a registrable domain; compare it as written
		}
		// Same domain is legitimate: Outlook sends "jane@x.com" <jane@x.com>.
		if claimed == m.From.RegisteredDomain {
			continue
		}
		out = append(out, Finding{
			RuleID:      r.ID(),
			Severity:    pb.Severity_SEVERITY_HIGH,
			Description: "Display name contains an email address from a different domain than the real sender",
			Evidence:    fromEvidence(m.From),
		})
		break // one finding per header; the evidence would be identical anyway
	}
	return out
}

// displayNameBrandMismatch fires on `"PayPal Support" <alerts@secure-login.net>`:
// the name claims a brand from brands.go, the address isn't one of its domains.
type displayNameBrandMismatch struct{}

func (displayNameBrandMismatch) ID() string { return "DISPLAY_NAME_BRAND_MISMATCH" }

func (r displayNameBrandMismatch) Check(_ context.Context, m *email.Message) []Finding {
	// Address == "" means From failed to parse: there's no real sender to judge.
	// An empty RegisteredDomain (e.g. an IP literal) still fires, since it
	// can't be the brand's domain.
	if m.From == nil || m.From.Name == "" || m.From.Address == "" {
		return nil
	}
	var out []Finding
	for _, b := range brandsInName(m.From.Name) {
		if b.ownsDomain(m.From.RegisteredDomain) || onlyNamesOwnDomain(m.From, b) {
			continue
		}
		out = append(out, Finding{
			RuleID:      r.ID(),
			Severity:    pb.Severity_SEVERITY_MEDIUM,
			Description: "Display name names a well-known brand, but the address is not one of that brand's domains",
			// Brand in the evidence: "PayPal via DocuSign" gives two findings,
			// and dedupe would merge them if the evidence were the same.
			Evidence: fmt.Sprintf("%s (brand: %s)", fromEvidence(m.From), b.Name),
		})
	}
	return out
}

// onlyNamesOwnDomain reports whether a's name mentions b only by spelling out
// a's own domain, as in "My-Crypto.com" <a@my-crypto.com>. Like the link rule,
// it exempts such a domain only if its public suffix supplies the brand's ".com".
func onlyNamesOwnDomain(a *email.Address, b Brand) bool {
	rd := a.RegisteredDomain
	if !hostNames(rd, b.Name) || namesBrand(rd, rd, b) {
		return false
	}
	name := strings.ToLower(foldLookalikes(asRead(a.Name)))
	for _, left := range brandsInName(strings.ReplaceAll(name, rd, " ")) {
		if left.Name == b.Name {
			return false
		}
	}
	return true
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
	seen := asRead(m.From.Name)
	plain := foldLookalikes(seen)
	if plain == seen && !splitByInvisible(m.From.Name) {
		return nil
	}
	return []Finding{{
		RuleID:      r.ID(),
		Severity:    pb.Severity_SEVERITY_MEDIUM,
		Description: "Display name is disguised with invisible characters or lookalike letters from another alphabet",
		// %+q spells out the lookalikes too, which %q prints as they look.
		// Address first, so clipping a long disguise doesn't cut it off.
		Evidence: fmt.Sprintf("<%s> reads as %q, spelled %+q", m.From.Address, plain, m.From.Name),
	}}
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
			Evidence:    fmt.Sprintf("%s: %q", header, a.Address),
		})
	}
	check("From", m.From)
	for _, rt := range m.ReplyTo {
		check("Reply-To", rt)
	}
	return out
}

// fromEvidence shows From as `"Name" <address>`. %q escapes control and
// invisible characters, so a zero-width space shows up as \u200b instead of
// hiding the trick from the analyst.
func fromEvidence(a *email.Address) string {
	return fmt.Sprintf("%q <%s>", a.Name, a.Address)
}
