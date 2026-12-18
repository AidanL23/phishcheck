package email

import (
	"errors"
	"fmt"
	"mime"
	"net"
	"net/mail"
	"net/textproto"
	"slices"
	"strings"

	"golang.org/x/net/html/charset"
	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"
)

// addrParser decodes display names in any charset, not just the stdlib's
// UTF-8/ASCII/Latin-1. Stateless, so goroutines can share it.
var addrParser = mail.AddressParser{
	WordDecoder: &mime.WordDecoder{CharsetReader: charset.NewReaderLabel},
}

// parseAddresses fills From, ReplyTo and ReturnPath from the raw headers. Decoding first
// could turn an encoded name into "Smith, John" and split it at the comma.
func parseAddresses(m *Message, h textproto.MIMEHeader) {
	froms := h.Values("From")
	switch {
	case len(froms) == 0:
		m.addParseError("From: header missing")
	case len(froms) > 1:
		// Two From headers is a spoofing trick: clients differ on which they show.
		m.addParseError("From: %d From headers, using the first", len(froms))
	}
	if len(froms) > 0 {
		m.From = parseFrom(m, "From", froms[0])
	}

	// Every Reply-To header, so a second one can't hide an address.
	lim := newReplyToLimit(m.From)
	for _, raw := range h.Values("Reply-To") {
		m.ReplyTo = append(m.ReplyTo, parseReplyTo(m, raw, lim)...)
	}
	// The topmost Return-Path is the one the delivering server wrote; any
	// below it came with the message. "<>" is the null sender of a bounce.
	if rps := h.Values("Return-Path"); len(rps) > 0 && strings.TrimSpace(rps[0]) != "<>" {
		m.ReturnPath = parseFrom(m, "Return-Path", rps[0])
	}
	if lim.dropped > 0 {
		// First, so the per-address errors before it can't push it past
		// the PARSE_ERROR rule's cap of 20: the report must say the rules
		// saw only part of the list.
		m.ParseErrors = slices.Insert(m.ParseErrors, 0, fmt.Sprintf(
			"Reply-To: %d addresses dropped; kept the first %d, then only those a rule could still score",
			lim.dropped, maxReplyTo))
	}
}

const (
	// maxReplyTo is how many Reply-To addresses are kept as they come.
	// Honest mail has a handful; a list of 70,000 is an attack (#45).
	maxReplyTo = 50

	// Past maxReplyTo, an address is kept only if a rule could still score
	// it, so padding the list can't push out the address that matters. The
	// numbers below copy internal/rules; its TestReplyToPaddingKeepsScore
	// fails if perRule or dnsDomains falls behind.

	// perRule is ruleCapFactor: scoring counts at most two findings of a rule.
	perRule = 2
	// dnsDomains is maxDNSDomains: the DNS rules look up From's domain and
	// the first distinct Reply-To domains, three in all. One more is kept,
	// so they still report that they skipped some.
	dnsDomains = 3
	// quotedAddressBytes is maxAddressBytes, where the rules cut an address
	// they quote. analyze drops a finding whose evidence repeats another's,
	// so only addresses that quote differently count toward perRule.
	quotedAddressBytes = 254
)

// replyToLimit decides which Reply-To addresses to keep, across all
// Reply-To headers, and counts the rest.
type replyToLimit struct {
	fromRD        string // From's registered domain; "" if unknown
	kept, dropped int
	// Up to perRule kept addresses, as quoted, that REPLY_TO_MISMATCH and
	// SENDER_DOMAIN_NO_TLD fire on.
	mismatch, noTLD []string
	dns             []string // domains the DNS rules will see, From's first
}

func newReplyToLimit(from *Address) *replyToLimit {
	l := &replyToLimit{}
	if from != nil && from.RegisteredDomain != "" {
		l.fromRD = from.RegisteredDomain
		l.dns = []string{dnsName(from.Domain)}
	}
	return l
}

// keep tests an address the way the rules that read Reply-To do:
// REPLY_TO_MISMATCH, SENDER_DOMAIN_NO_TLD and the DNS rules' senderDomains.
func (l *replyToLimit) keep(address string) bool {
	d := addressDomain(address)
	rd, _ := RegisteredDomain(d) // "" when unknown
	quoted := Clip(address, quotedAddressBytes)
	newFinding := func(fires bool, kept []string) bool {
		return fires && len(kept) < perRule && !slices.Contains(kept, quoted)
	}
	mismatch := newFinding(rd != "" && l.fromRD != "" && rd != l.fromRD, l.mismatch)
	noTLD := newFinding(d != "" && !strings.Contains(d, ".") && !strings.HasPrefix(d, "["), l.noTLD)
	newDNS := rd != "" && len(l.dns) <= dnsDomains && !slices.Contains(l.dns, dnsName(d))
	if l.kept >= maxReplyTo && !mismatch && !noTLD && !newDNS {
		l.dropped++
		return false
	}
	l.kept++
	if mismatch {
		l.mismatch = append(l.mismatch, quoted)
	}
	if noTLD {
		l.noTLD = append(l.noTLD, quoted)
	}
	if newDNS {
		l.dns = append(l.dns, dnsName(d))
	}
	return true
}

// dnsName is the form the DNS rules compare domains in.
func dnsName(domain string) string {
	if a, err := idna.Punycode.ToASCII(domain); err == nil {
		return a
	}
	return domain
}

// parseFrom parses a header that holds one mailbox: From or Return-Path. It
// never returns nil, so a bad header still reaches the report.
func parseFrom(m *Message, field, raw string) *Address {
	a, err := addrParser.Parse(raw)
	if err != nil {
		return recoverAddress(m, field, raw, err)
	}
	out := newAddress(m, field, raw, a)
	// net/mail decodes the encoded-words it can and leaves the rest, so
	// "=?Q?Pay?= =?B?UGFs?=" (unpadded) becomes "Pay =?B?UGFs?=", and decoding
	// that keeps the space clients drop between two encoded-words. So
	// WrittenName, a lenient client's reading, decodes the phrase as written,
	// and CutName, Thunderbird's, is cut from it, as recoverAddress does
	// (reviews of PR #53).
	// Name stays: read from the header, it joins words net/mail kept apart.
	// Only a phrase with no quotes, escapes or comments, which net/mail would
	// read differently.
	if lt := strings.LastIndexByte(raw, '<'); lt >= 0 && strings.Contains(a.Name, "=?") {
		if phrase := strings.TrimSpace(raw[:lt]); !strings.ContainsAny(phrase, `"\()`) {
			if written := looseName(phrase); written != out.Name {
				out.WrittenName = written
			}
			if cut := cutName(phrase); cut != out.Name {
				out.CutName = cut
			}
		}
	}
	return out
}

// parseReplyTo parses one Reply-To value, which may list several mailboxes,
// and keeps those lim allows.
func parseReplyTo(m *Message, raw string, lim *replyToLimit) []*Address {
	list, err := addrParser.ParseList(raw)
	if err != nil {
		a := recoverAddress(m, "Reply-To", raw, err)
		if !lim.keep(a.Address) {
			return nil
		}
		return []*Address{a}
	}
	// Cleaned once and shared: every address keeps the whole header as Raw,
	// and cleaning it per address took time and memory that grew with the
	// square of the list (#45). newAddress's own ToValidUTF8 then finds
	// nothing to replace and returns the same string.
	raw = strings.ToValidUTF8(raw, "\uFFFD")
	var out []*Address
	for _, a := range list {
		if lim.keep(a.Address) {
			out = append(out, newAddress(m, "Reply-To", raw, a))
		}
	}
	return out
}

// recoverAddress salvages headers net/mail rejects, like the unquoted
// `john@paypal.com <x@evil.net>` spoof, by keeping the final <...> if it
// parses on its own. The error is recorded either way.
func recoverAddress(m *Message, field, raw string, parseErr error) *Address {
	lt, gt := strings.LastIndexByte(raw, '<'), strings.LastIndexByte(raw, '>')
	if lt >= 0 && gt > lt {
		if a, err := addrParser.Parse(raw[lt : gt+1]); err == nil {
			phrase := strings.Trim(strings.TrimSpace(raw[:lt]), `"`)
			a.Name = decodeName(phrase)
			m.addParseError("%s: %v; recovered <%s> from %s", field, parseErr, a.Address, clip(raw))
			out := newAddress(m, field, raw, a)
			// a.Name is decoded already, so newAddress found nothing to cut.
			if cut := cutName(phrase); cut != out.Name {
				out.CutName = cut
			}
			return out
		}
	}
	m.addParseError("%s: %v: %s", field, parseErr, clip(raw))
	return &Address{Raw: strings.ToValidUTF8(raw, "\uFFFD")}
}

// decodeName decodes the encoded-words in a name one at a time, as
// Thunderbird does: a word that fails stays as written and the others are
// still decoded, so one bad word can't hide the name (#43). Whitespace
// between two encoded-words is dropped (RFC 2047 §6.2), even if one failed.
func decodeName(s string) string { return decodeWords(s, false, false) }

// cutName decodes s as decodeName does, but drops the incomplete last group
// of base64 that lost its padding, as Thunderbird does.
func cutName(s string) string { return decodeWords(s, true, false) }

// looseName decodes s as decodeName does, but reads Q with raw bytes past
// ASCII, which Go rejects, with them as written, as Thunderbird does. A
// strict client shows that word encoded, as decodeName leaves it, and
// either reading can hide a brand or an address (review of PR #53).
func looseName(s string) string { return decodeWords(s, false, true) }

func decodeWords(s string, cut, loose bool) string {
	var b strings.Builder
	afterWord := false // the last thing written was an encoded-word
	for {
		i := strings.Index(s, "=?")
		if i < 0 {
			break
		}
		n := encodedWordLen(s[i:])
		if n == 0 {
			b.WriteString(s[:i+2])
			s = s[i+2:]
			afterWord = false
			continue
		}
		if !afterWord || strings.TrimLeft(s[:i], " \t\r\n") != "" {
			b.WriteString(s[:i])
		}
		b.WriteString(decodeWord(s[i:i+n], cut, loose))
		s = s[i+n:]
		afterWord = true
	}
	b.WriteString(s)
	return strings.ToValidUTF8(b.String(), "\uFFFD")
}

// encodedWordLen returns the length of the encoded-word s starts with, or 0
// if it doesn't start with one: =?charset?B?text?= or the same with Q.
func encodedWordLen(s string) int {
	q := strings.IndexByte(s[2:], '?')
	if q < 0 {
		return 0
	}
	enc := 2 + q + 1
	if len(s) < enc+2 || !strings.ContainsRune("BbQq", rune(s[enc])) || s[enc+1] != '?' {
		return 0
	}
	text := enc + 2
	e := strings.IndexByte(s[text:], '?')
	if e < 0 || text+e+1 >= len(s) || s[text+e+1] != '=' {
		return 0
	}
	return text + e + 2
}

// decodeWord decodes one encoded-word, or returns it as written if it can't.
// An RFC 2231 language (=?utf-8*en?Q?Pay?=) is dropped: Go's decoder rejects
// it, and clients that show it would join the words. Base64 that lost its
// padding is decoded in full, or with cut, without the incomplete last group
// as Thunderbird shows it. Clients differ, and either reading can hide a
// brand: in full, "Secure PayPal" loses no letters, while Thunderbird cuts
// "DHLto" to "DHL" (review of PR #53). With loose, see looseName.
func decodeWord(word string, cut, loose bool) string {
	parts := strings.Split(word, "?") // "=", charset, encoding, text, "="
	charset, _, _ := strings.Cut(parts[1], "*")
	if dec, err := addrParser.WordDecoder.Decode("=?" + charset + "?" + parts[2] + "?" + parts[3] + "?="); err == nil {
		return dec
	}
	if loose && (parts[2] == "Q" || parts[2] == "q") && strings.ContainsFunc(parts[3], func(r rune) bool { return r > '~' }) {
		var text strings.Builder
		for i := range len(parts[3]) {
			if c := parts[3][i]; c > '~' {
				fmt.Fprintf(&text, "=%02X", c)
			} else {
				text.WriteByte(c)
			}
		}
		if dec, err := addrParser.WordDecoder.Decode("=?" + charset + "?Q?" + text.String() + "?="); err == nil {
			return dec
		}
	}
	if parts[2] == "B" || parts[2] == "b" {
		text := strings.ReplaceAll(parts[3], "=", "")
		if cut || len(text)%4 == 1 {
			text = text[:len(text)-len(text)%4] // one character is no byte
		}
		text += strings.Repeat("=", (4-len(text)%4)%4)
		if dec, err := addrParser.WordDecoder.Decode("=?" + charset + "?B?" + text + "?="); err == nil {
			return dec
		}
	}
	return word
}

// newAddress fills the domain fields. A domain error is recorded, but the
// address is kept as evidence.
func newAddress(m *Message, field, raw string, a *mail.Address) *Address {
	out := &Address{
		// net/mail leaves an encoded-word as is inside quotes (RFC 2047 §5) or
		// next to other letters, but many mail clients decode it. Decoding
		// again can also change what was right already, so both are kept.
		Name: decodeName(a.Name),
		// proto3 strings must be valid UTF-8, or proto.Marshal fails on Day 5.
		StdName: strings.ToValidUTF8(a.Name, "\uFFFD"),
		CutName: cutName(a.Name),
		Address: a.Address,
		Raw:     strings.ToValidUTF8(raw, "\uFFFD"),
	}
	if out.CutName == out.Name {
		out.CutName = ""
	}
	if loose := looseName(a.Name); loose != out.Name {
		out.WrittenName = loose
	}
	out.Domain = addressDomain(a.Address)
	rd, err := RegisteredDomain(out.Domain)
	if err != nil {
		m.addParseError("%s: %s: %v", field, a.Address, err)
		return out
	}
	out.RegisteredDomain = rd
	return out
}

// addressDomain is the lowercased domain of an address, without a trailing
// dot. Last '@', because a quoted local part can contain one:
// "a@paypal.com"@evil.net belongs to evil.net.
func addressDomain(address string) string {
	if at := strings.LastIndexByte(address, '@'); at >= 0 {
		return strings.TrimSuffix(strings.ToLower(address[at+1:]), ".")
	}
	return ""
}

// RegisteredDomain returns the eTLD+1 from the Public Suffix List:
// mail.paypal.com -> paypal.com, paypal.com.evil.net -> evil.net.
// Exported for Day 4's link rules.
func RegisteredDomain(host string) (string, error) {
	// The library doesn't lowercase; "PayPal.COM" would never match "paypal.com".
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	switch {
	case h == "":
		return "", errors.New("empty domain")
	case strings.HasPrefix(h, "["):
		// The library would return "2.1]" for [192.0.2.1].
		return "", fmt.Errorf("domain literal %s has no registered domain", h)
	case net.ParseIP(h) != nil:
		return "", fmt.Errorf("IP address %s has no registered domain", h)
	}
	// Fails on bare suffixes ("co.uk"), single labels ("localhost"), "a..com".
	return publicsuffix.EffectiveTLDPlusOne(h)
}
