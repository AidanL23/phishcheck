package email

import (
	"net/netip"
	"net/textproto"
	"regexp"
	"strings"
)

// maxHops: MTAs bounce mail after ~100 hops (RFC 5321 §6.3); more is padding.
const maxHops = 100

var (
	// Runs on comment-blanked text, so "(... with cipher ...)" can't set With.
	keywordRE = regexp.MustCompile(`(?i)(?:^|\s)(from|by|with)\s+([^\s;]+)`)

	// An IP inside [...] or (...); netip.ParseAddr rejects false matches.
	ipRE = regexp.MustCompile(`[\[(](?:IPv6:)?([0-9A-Fa-f:.]+)[\])]`)
)

// parseReceived fills m.Received in header order; index 0 is the most recent hop.
func parseReceived(m *Message, h textproto.MIMEHeader) {
	values := h.Values("Received")
	if len(values) > maxHops {
		// Keep the top hops: they're nearest the recipient and hardest to forge.
		m.addParseError("Received: %d headers, parsed the first %d", len(values), maxHops)
		values = values[:maxHops]
	}
	for i, raw := range values {
		m.Received = append(m.Received, parseHop(m, i, raw))
	}
}

// parseHop splits "from X (rdns [ip]) by Y with Z id N; date".
// Missing parts stay "" and are not errors.
func parseHop(m *Message, index int, raw string) ReceivedHop {
	// UTF-8 for proto is guaranteed once, at the end of Parse (see Message.stringFields).
	s := strings.ToValidUTF8(raw, "\uFFFD")
	hop := ReceivedHop{Index: index, Raw: s}

	clean, ok := blankComments(s)
	if !ok {
		m.addParseError("Received[%d]: unclosed '(': %s", index, clip(s))
	}

	// Date is after the last ';' outside a comment; cut from s to keep "(UTC)".
	clauses := clean
	if semi := strings.LastIndexByte(clean, ';'); semi >= 0 {
		hop.Date = strings.TrimSpace(s[semi+1:])
		clauses = clean[:semi]
	}

	// First match per keyword wins; fromEnd and byStart bound the from clause.
	fromEnd, byStart := 0, len(clauses)
	for _, mt := range keywordRE.FindAllStringSubmatchIndex(clauses, -1) {
		kw, val := strings.ToLower(clauses[mt[2]:mt[3]]), clauses[mt[4]:mt[5]]
		switch {
		case kw == "from" && hop.From == "":
			hop.From, fromEnd = val, mt[5]
		case kw == "by" && hop.By == "":
			hop.By, byStart = val, mt[2]
		case kw == "with" && hop.With == "":
			hop.With = val
		}
	}

	// Look after the from host so a sender-chosen HELO "[9.9.9.9]" is
	// skipped and the IP the server saw is taken.
	if fromEnd <= byStart {
		for _, mt := range ipRE.FindAllStringSubmatch(s[fromEnd:byStart], -1) {
			if addr, err := netip.ParseAddr(mt[1]); err == nil {
				hop.IP = addr.Unmap().String() // ::ffff:1.2.3.4 -> 1.2.3.4
				break
			}
		}
	}
	return hop
}

// blankComments replaces each (comment) with spaces of equal length, so
// indexes match s. ok is false if a '(' never closes.
func blankComments(s string) (string, bool) {
	b := []byte(s)
	depth, start := 0, 0
	for i := 0; i < len(b); i++ {
		switch {
		case depth > 0 && b[i] == '\\' && i+1 < len(b):
			// "\)" doesn't close a comment.
			b[i], b[i+1] = ' ', ' '
			i++
		case b[i] == '(':
			if depth == 0 {
				start = i
			}
			depth++ // comments can nest
			b[i] = ' '
		case b[i] == ')' && depth > 0:
			depth--
			b[i] = ' '
		case depth > 0:
			b[i] = ' '
		}
	}
	if depth > 0 {
		// Restore the unclosed part so "by" and the date stay visible.
		copy(b[start:], s[start:])
		return string(b), false
	}
	return string(b), true
}
