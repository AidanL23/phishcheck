package rules

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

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
	for _, name := range nameReadings(m.From) {
		// visible() first, so "john＠paypal.com" (fullwidth @) still matches.
		for _, match := range embeddedDomain.FindAllStringSubmatch(strings.ToLower(visible(name)), -1) {
			claimed, err := email.RegisteredDomain(match[1])
			if err != nil {
				claimed = match[1] // not a registrable domain; compare it as written
			}
			// Same domain is legitimate: Outlook sends "jane@x.com" <jane@x.com>.
			if claimed == m.From.RegisteredDomain {
				continue
			}
			// One finding per header.
			return []Finding{{
				RuleID:      r.ID(),
				Severity:    pb.Severity_SEVERITY_HIGH,
				Description: "Display name contains an email address from a different domain than the real sender",
				Evidence:    fromEvidence(name, m.From.Address),
			}}
		}
	}
	return nil
}

// nameReadings returns a's name as clients may show it: one reading, or two if
// the encoding is malformed. The name rules check both, since each is what
// somebody sees.
func nameReadings(a *email.Address) []string {
	if a.StdName == "" || a.StdName == a.Name {
		return []string{shortened(a.Name)}
	}
	return []string{shortened(a.Name), shortened(a.StdName)}
}

// maxNameBytes is how much of a name the rules read. No client shows this much,
// and a 25 MB name would take longer than the job has.
const maxNameBytes = 64 << 10

// shortened cuts a name longer than maxNameBytes. It first reduces each run of
// blank, hidden and combining characters to one of each kind, or padding could
// push "PayPal" past the cut while a reader still sees it.
func shortened(name string) string {
	if len(name) <= maxNameBytes {
		return name
	}
	var b strings.Builder
	var blank, hidden, mark bool // already kept from this run
	for _, r := range name {
		var kept *bool
		switch {
		case unicode.IsSpace(r) || strings.ContainsRune(fillers, r):
			kept = &blank
		case invisible(r) || control(r):
			kept = &hidden
		case unicode.Is(unicode.Mn, r):
			kept = &mark
		default:
			blank, hidden, mark = false, false, false
		}
		if kept != nil {
			if *kept {
				continue
			}
			*kept = true
		}
		if b.Len()+utf8.RuneLen(r) > maxNameBytes {
			return dropHalfWord(b.String())
		}
		b.WriteRune(r)
	}
	return b.String()
}

// dropHalfWord removes the word or domain a cut went through: half of one can
// read as another's. Anything longer than a domain can be is kept.
func dropHalfWord(cut string) string {
	const maxDomain = 253
	whole := strings.TrimRightFunc(cut, func(r rune) bool {
		return letterOrDigit(r) || r == '.' || r == '-' || invisible(r) || control(r) || unicode.Is(unicode.Mn, r)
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
	if m.From == nil || m.From.Name == "" || m.From.Address == "" {
		return nil
	}
	var out []Finding
	seen := map[string]bool{} // one finding per brand, even if both readings name it
	for _, name := range nameReadings(m.From) {
		for _, b := range brandsInName(name) {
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
			Evidence: fmt.Sprintf("<%s> reads as %q, spelled %+q", m.From.Address, plain, name),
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
			Evidence:    fmt.Sprintf("%s: %q", header, a.Address),
		})
	}
	check("From", m.From)
	for _, rt := range m.ReplyTo {
		check("Reply-To", rt)
	}
	return out
}

// fromEvidence shows a reading of From as `"Name" <address>`. %q escapes control and
// invisible characters, so a zero-width space shows up as \u200b instead of
// hiding the trick from the analyst.
func fromEvidence(name, address string) string {
	return fmt.Sprintf("%q <%s>", name, address)
}
