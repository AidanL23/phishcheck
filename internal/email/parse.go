package email

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/jhillyerd/enmime/v2"
	"github.com/jhillyerd/enmime/v2/mediatype"
)

// parser is shared by all workers; ReadEnvelope never mutates it.
var parser = enmime.NewParser(
	// Don't convert HTML to text, or Day 4 extracts HTML links twice.
	enmime.DisableTextConversion(true),
	// Real mail has a few parts; thousands is a resource-exhaustion attempt.
	enmime.MaxMIMEParts(500),
	enmime.SetCustomParseMediaType(parseMediaType),
)

// parseMediaType is enmime's own, except that only a multipart has a boundary:
// enmime looks for parts in anything with one, and drops an attachment's
// content. A type with no slash, such as a cut "multipart", keeps it.
func parseMediaType(ctype string) (string, map[string]string, []string, error) {
	mtype, params, invalid, err := mediatype.Parse(ctype)
	if strings.Contains(mtype, "/") && !strings.HasPrefix(mtype, "multipart/") {
		delete(params, "boundary")
	}
	return mtype, params, invalid, err
}

// Options carries the config values Parse needs. The caller fills it from config,
// so the email package never imports internal/config.
type Options struct {
	TrustedAuthserv string // PHISHCHECK_TRUSTED_AUTHSERV; "" trusts no A-R header
}

// Parse turns raw .eml bytes into a Message. It errors only if raw is not an
// email or its MIME structure is unreadable; smaller problems go into ParseErrors.
func Parse(raw []byte, opts Options) (*Message, error) {
	return parse(raw, opts, false)
}

// parse is Parse; nested is true for an attached email, in which no login
// result proves a pass and attached emails are not read.
func parse(raw []byte, opts Options, nested bool) (*Message, error) {
	// Hash before parsing so even a failed parse can be traced to its file.
	sum := sha256.Sum256(raw)
	m := &Message{RawSHA256: hex.EncodeToString(sum[:])}

	// A blank line would end the headers before the first one, and a byte
	// order mark would hide it.
	raw = bytes.TrimLeft(raw, "\ufeff \t\r\n")
	if err := checkFormat(raw); err != nil {
		return nil, err
	}

	env, err := parser.ReadEnvelope(bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("email: parse %s: %w", m.RawSHA256[:12], err)
	}

	// GetHeader decodes encoded-words (=?UTF-8?B?...?=).
	m.Subject = env.GetHeader("Subject")
	m.Date = env.GetHeader("Date")

	// Bodies arrive decoded. Skip empties so len()==0 means "no body".
	if env.Text != "" {
		m.TextParts = append(m.TextParts, env.Text)
	}
	if env.HTML != "" {
		m.HTMLParts = append(m.HTMLParts, env.HTML)
	}

	// Problems enmime recovered from, e.g. "[W] Malformed Base64: ...".
	for _, e := range env.Errors {
		// enmime adds this to every HTML-only email, even with text conversion
		// off. It describes a normal message, not a parse problem.
		if e.Name == enmime.ErrorPlainTextFromHTML && !e.Severe {
			continue
		}
		m.ParseErrors = append(m.ParseErrors, e.Error())
	}

	// Root is non-nil whenever ReadEnvelope succeeds; the check is cheap
	// insurance against a nil-pointer panic on input nobody anticipated.
	if env.Root != nil {
		parseAddresses(m, env.Root.Header)
		parseRecipients(m, env.Root.Header)
		// Top-level headers only; an attached .eml's Received headers aren't this message's.
		parseReceived(m, env.Root.Header)
		// Same for A-R. Header order is kept for the report; trust is by authserv-id only.
		for _, v := range env.Root.Header.Values("Authentication-Results") {
			ar := ParseAuthResults(v, opts.TrustedAuthserv)
			ar.PassUnproven = ar.PassUnproven || nested
			if ar.AuthservID == "" {
				m.addParseError("Authentication-Results: missing authserv-id: %s", clip(ar.Raw))
			}
			m.AuthResults = append(m.AuthResults, ar)
		}
	}

	parseAttachments(m, env)
	parseAttached(m, env, opts, nested)
	// Before the UTF-8 pass: link hrefs and text come straight from the HTML.
	parseLinks(m)

	// Last step: guarantee every string is valid UTF-8 so proto.Marshal can't
	// fail on this email. Must stay the final step; anything appended after
	// this loop would bypass it.
	for _, p := range m.stringFields() {
		*p = strings.ToValidUTF8(*p, "\uFFFD")
	}
	// After the clean-up, so strings that only became equal once cleaned
	// are also merged. The PARSE_ERROR cap then counts distinct errors.
	m.ParseErrors = dedupe(m.ParseErrors)
	return m, nil
}

// maxParseErrorBytes cuts each recorded parse error. Some quote part of the
// email, such as an address with a 17 MB domain, which the error from
// publicsuffix then repeats (#46). Under analyze's 2 KB evidence cut, so
// that cut leaves this one, and its "[N more bytes]", alone.
const maxParseErrorBytes = 1024

// addParseError records a non-fatal problem, reported as INFO.
// ToValidUTF8 keeps proto.Marshal from failing.
func (m *Message) addParseError(format string, args ...any) {
	msg := Clip(fmt.Sprintf(format, args...), maxParseErrorBytes)
	m.ParseErrors = append(m.ParseErrors, strings.ToValidUTF8(msg, "\uFFFD"))
}

// clip truncates and quotes a header for an error message; %q escapes bad
// bytes and control characters.
func clip(s string) string {
	const limit = 200
	if len(s) > limit {
		s = s[:limit] + "..."
	}
	return fmt.Sprintf("%q", s)
}

// dedupe keeps the first copy of each string, in order. It reuses ss's
// backing array, which is fine because Parse owns ParseErrors.
func dedupe(ss []string) []string {
	seen := make(map[string]struct{}, len(ss))
	out := ss[:0]
	for _, s := range ss {
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}
