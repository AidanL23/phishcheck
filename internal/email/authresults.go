package email

import (
	"regexp"
	"strings"
	"unicode"
)

// AuthResult is one parsed Authentication-Results header (RFC 8601).
// Rules only believe SPF/DKIM/DMARC when Trusted is true; trust is by authserv-id, not position.
type AuthResult struct {
	AuthservID   string // e.g. "mx.google.com"; "" if missing
	SPF          string // "pass", "fail", "softfail", ...; "" if absent
	DKIM         string
	DMARC        string
	DMARCFrom    string   // the dmarc result's header.from, lowercased: the From domain DMARC judged; "" if absent
	DMARCNotPass bool     // some dmarc result in this header was not a pass, even if DMARC is one
	DMARCFailed  bool     // some dmarc result in this header was fail, even if DMARC is a pass
	SPFPassed    []string // domains SPF passed for (smtp.mailfrom), lowercased; "" is one the header doesn't name
	DKIMPassed   []string // domains with a DKIM signature that passed (header.d or header.i), lowercased; "" as in SPFPassed
	Unchecked    []string // domains whose SPF or DKIM check gave temperror, lowercased; "" as in SPFPassed
	PassUnproven bool     // a pass here is no proof, and a DMARC one excuses nothing: the header was encoded (see ParseAuthResults), or is in an attached email (see parseAttached)
	Trusted      bool
	Raw          string // the value, decoded if it was encoded; used as evidence
}

// stringFields lists every string in a, for Message.stringFields.
// The bools (DMARCNotPass, DMARCFailed, PassUnproven and Trusted) hold no text, so they are not listed.
func (a *AuthResult) stringFields() []*string {
	out := []*string{&a.AuthservID, &a.SPF, &a.DKIM, &a.DMARC, &a.DMARCFrom, &a.Raw}
	for i := range a.SPFPassed {
		out = append(out, &a.SPFPassed[i])
	}
	for i := range a.DKIMPassed {
		out = append(out, &a.DKIMPassed[i])
	}
	for i := range a.Unchecked {
		out = append(out, &a.Unchecked[i])
	}
	return out
}

// RFC 8601 allows whitespace around "=".
var spacesAroundEquals = regexp.MustCompile(`\s*=\s*`)

// Picks one result when a method repeats (e.g. several DKIM signatures).
// "pass" wins: one valid signature is a DKIM pass; alignment is DMARC's job.
var resultRank = map[string]int{
	"pass": 7, "fail": 6, "softfail": 5, "neutral": 4,
	"temperror": 3, "permerror": 2, "policy": 1, "none": 0,
}

// ParseAuthResults parses one header value. An empty trustedAuthserv trusts nothing.
//
// Microsoft encodes the whole value when the From domain has styled letters
// (#68). Its failures count like any other, but its pass proves nothing: a
// server that removes forged headers in its own name may not look inside an
// encoded one.
func ParseAuthResults(value, trustedAuthserv string) AuthResult {
	encoded := allEncodedWords(value)
	if encoded {
		value = decodeName(value)
	}
	ar := AuthResult{Raw: strings.TrimSpace(value), PassUnproven: encoded}

	clauses := splitClauses(value)
	if len(clauses) == 0 {
		return ar
	}

	// Clause 0 is "authserv-id [version]"; drop the version.
	if f := strings.Fields(clauses[0]); len(f) > 0 {
		ar.AuthservID = f[0]
	}

	for _, clause := range clauses[1:] {
		fields := fieldsQuoted(spacesAroundEquals.ReplaceAllString(clause, "="))
		if len(fields) == 0 {
			continue
		}
		// fields[0] is "method[/version]=result"; properties stay in Raw.
		method, result, ok := strings.Cut(fields[0], "=")
		if !ok {
			continue // "none": no checks ran
		}
		method, _, _ = strings.Cut(method, "/")
		result = strings.ToLower(result)

		switch strings.ToLower(method) {
		case "spf":
			ar.SPF = better(ar.SPF, result)
			switch domain := domainOf(fields[1:], "smtp.mailfrom"); result {
			case "pass":
				ar.SPFPassed = append(ar.SPFPassed, domain)
			case "temperror":
				ar.Unchecked = append(ar.Unchecked, domain)
			}
		case "dkim":
			ar.DKIM = better(ar.DKIM, result)
			switch domain := domainOf(fields[1:], "header.d", "header.i"); result {
			case "pass":
				ar.DKIMPassed = append(ar.DKIMPassed, domain)
			case "temperror":
				ar.Unchecked = append(ar.Unchecked, domain)
			}
		case "dmarc":
			// A pass for one From beside a fail for another (two From
			// headers) is no proof for the message (review of PR #53).
			ar.DMARCNotPass = ar.DMARCNotPass || result != "pass"
			ar.DMARCFailed = ar.DMARCFailed || result == "fail"
			// header.from goes with the result kept: a pass is only proof
			// for the domain it was checked against.
			if kept := better(ar.DMARC, result); kept != ar.DMARC {
				ar.DMARC, ar.DMARCFrom = kept, property(fields[1:], "header.from")
			}
		}
	}

	ar.Trusted = isTrustedAuthserv(ar.AuthservID, trustedAuthserv)
	return ar
}

// allEncodedWords reports whether s is encoded-words from end to end. One
// inside a plain header is left alone: the sender chooses parts of it, such as
// smtp.mailfrom, and decoded there could add "; dmarc=pass".
func allEncodedWords(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" {
		return false
	}
	for s != "" {
		if !strings.HasPrefix(s, "=?") {
			return false
		}
		n := encodedWordLen(s)
		if n == 0 {
			return false
		}
		s = strings.TrimSpace(s[n:])
	}
	return true
}

// property returns the value of key ("header.from") among a clause's
// properties, lowercased and unquoted, or "".
func property(fields []string, key string) string {
	for _, f := range fields {
		k, v, ok := strings.Cut(f, "=")
		if ok && strings.EqualFold(k, key) {
			return strings.ToLower(strings.Trim(v, `"`))
		}
	}
	return ""
}

// fieldsQuoted is strings.Fields, but spaces inside double quotes don't split.
// The sender chooses the text in smtp.mailfrom="x@acme.com y"@evil.net, and
// can put a quote in it as \".
func fieldsQuoted(s string) []string {
	quoted, escaped := false, false
	return strings.FieldsFunc(s, func(r rune) bool {
		switch {
		case escaped:
			escaped = false
		case r == '\\' && quoted:
			escaped = true
		case r == '"':
			quoted = !quoted
		}
		return !quoted && unicode.IsSpace(r)
	})
}

// domainOf returns the domain in the first of keys that has one, given as a
// domain or an address, or "".
func domainOf(fields []string, keys ...string) string {
	for _, key := range keys {
		v := property(fields, key)
		if at := strings.LastIndexByte(v, '@'); at >= 0 {
			v = v[at+1:]
		} else if eq := strings.LastIndexByte(v, '='); eq >= 0 {
			// An empty value takes in the next property, because spaces
			// around "=" are dropped: "smtp.mailfrom= smtp.helo=x.com".
			v = v[eq+1:]
		}
		if v != "" {
			return v
		}
	}
	return ""
}

// Both must be non-empty, or a header with no authserv-id would match an unset config.
func isTrustedAuthserv(id, trusted string) bool {
	trusted = strings.TrimSpace(trusted)
	return id != "" && trusted != "" && strings.EqualFold(id, trusted)
}

func better(current, next string) string {
	if current == "" || resultRank[next] > resultRank[current] {
		return next
	}
	return current
}

// splitClauses splits on ';', dropping (comments) and keeping "quoted strings" whole,
// since both can contain ';' (e.g. Gmail's "spf=pass (google.com: domain of ...)").
func splitClauses(value string) []string {
	var (
		clauses []string
		cur     strings.Builder
		depth   int // comments can nest
		inQuote bool
		escaped bool
	)
	for _, r := range value {
		switch {
		case escaped:
			escaped = false
			if depth == 0 {
				cur.WriteRune(r)
			}
		case r == '\\' && (inQuote || depth > 0):
			escaped = true
			if depth == 0 {
				cur.WriteRune(r)
			}
		case inQuote:
			cur.WriteRune(r)
			if r == '"' {
				inQuote = false
			}
		case r == '(':
			depth++
		case r == ')' && depth > 0:
			depth--
			if depth == 0 {
				cur.WriteRune(' ') // keep tokens around the comment apart
			}
		case depth > 0:
			// inside a comment: drop
		case r == '"':
			inQuote = true
			cur.WriteRune(r)
		case r == ';':
			clauses = append(clauses, strings.TrimSpace(cur.String())) // empty clause 0 = no authserv-id
			cur.Reset()
		default:
			cur.WriteRune(r)
		}
	}
	if s := strings.TrimSpace(cur.String()); s != "" {
		clauses = append(clauses, s)
	}
	return clauses
}
