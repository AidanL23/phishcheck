package email

import (
	"errors"
	"fmt"
	"iter"
	"mime"
	"net"
	"net/mail"
	"net/textproto"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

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

// maxRecipients is how many different addresses parseRecipients keeps: enough
// to tell who the mail is for, however long the list is.
const maxRecipients = 50

// parseRecipients reads the addresses in To and Cc. The sender writes both, so
// they say who the mail claims to be for.
func parseRecipients(m *Message, h textproto.MIMEHeader) {
	seen := map[string]bool{}
	for _, raw := range slices.Concat(h.Values("To"), h.Values("Cc")) {
		for a := range recipientsIn(raw) {
			if a = strings.ToLower(a); seen[a] {
				continue
			}
			if len(m.Recipients) == maxRecipients {
				return
			}
			seen[a] = true
			m.Recipients = append(m.Recipients, a)
		}
	}
}

// recipientsIn yields the addresses in one To or Cc value. In one net/mail
// rejects, or a very long one, it takes any word with an "@", or one that
// starts as an Exchange address does, so a broken list still shows them. Text
// in quotes is a name, unless there is nothing else. A lone word is a user of
// the sending machine, as in "To: root".
func recipientsIn(raw string) iter.Seq[string] {
	const maxParsed = 64 << 10 // net/mail is slow on megabytes
	return func(yield func(string) bool) {
		if len(raw) <= maxParsed {
			if list, err := addrParser.ParseList(raw); err == nil {
				for _, a := range list {
					if !yield(a.Address) {
						return
					}
				}
				return
			}
		}
		decoded := decodeName(raw)
		found := false
		for a := range addressWords(blankQuoted(decoded)) {
			found = true
			if !yield(a) {
				return
			}
		}
		if found || strings.Contains(decoded, "<") {
			return
		}
		if localUser.MatchString(decoded) {
			yield(strings.TrimSpace(decoded))
			return
		}
		for a := range addressWords(decoded) {
			if !yield(a) {
				return
			}
		}
	}
}

var localUser = regexp.MustCompile(`^\s*[a-z][a-z0-9._-]*\s*$`)

// addressWords yields each word of s that is an address, or starts one of
// Exchange's.
func addressWords(s string) iter.Seq[string] {
	return func(yield func(string) bool) {
		text := strings.NewReplacer(" @", "@", "@ ", "@").Replace(s)
		separator := func(r rune) bool { return unicode.IsSpace(r) || strings.ContainsRune(`<>()",;:`, r) }
		for word := range strings.FieldsFuncSeq(text, separator) {
			local, domain, _ := strings.Cut(word, "@")
			domain, _, _ = strings.Cut(domain, "@")
			switch {
			case IsExchangeAddress(word):
			case local != "" && domain != "":
				word = local + "@" + domain
			default:
				continue
			}
			if !yield(word) {
				return
			}
		}
	}
}

// IsExchangeAddress reports whether s is how Exchange names a mailbox of its
// own organization, "/O=CONTOSO/OU=.../CN=BLEE". Outlook saves colleagues' mail
// with it.
func IsExchangeAddress(s string) bool {
	return len(s) > 3 && strings.EqualFold(s[:3], "/o=")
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
	mismatch := newFinding(rd != "" && l.fromRD != "" && dnsName(rd) != dnsName(l.fromRD), l.mismatch)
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
	return newAddress(m, field, raw, a)
}

// parseReplyTo parses one Reply-To value, which may list several mailboxes,
// and keeps those lim allows.
func parseReplyTo(m *Message, raw string, lim *replyToLimit) []*Address {
	list, err := addrParser.ParseList(raw)
	if err != nil {
		// One bad mailbox must not hide the others, so each is read on its own.
		start := 0
		for i, c := range []byte(blankQuoted(raw) + ",") {
			if c != ',' && c != ';' && c != '>' {
				continue
			}
			if name, address, _ := recoverMailbox(raw[start:i]); address != "" {
				list = append(list, &mail.Address{Name: name, Address: address})
			}
			start = min(i+1, len(raw))
		}
		if len(list) == 0 {
			a := recoverAddress(m, "Reply-To", raw, err)
			if !lim.keep(a.Address) {
				return nil
			}
			return []*Address{a}
		}
		m.addParseError("Reply-To: %v; recovered %d addresses from %s", err, len(list), clip(raw))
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
// `john@paypal.com <x@evil.net>` spoof (see recoverMailbox). The error is
// recorded either way.
func recoverAddress(m *Message, field, raw string, parseErr error) *Address {
	name, address, unread := recoverMailbox(raw)
	if address == "" {
		// From may list several authors: "ann@acme.com, bob@acme.com". On
		// different domains it stays unreadable, or a trusted one could be
		// added last.
		if list, err := addrParser.ParseList(raw); err == nil && len(list) > 1 && oneDomain(list) {
			last := list[len(list)-1] // the one recoverMailbox would take
			m.addParseError("%s: %d addresses, using the last, <%s>", field, len(list), last.Address)
			return newAddress(m, field, raw, last)
		}
		m.addParseError("%s: %v: %s", field, parseErr, clip(raw))
		return &Address{Name: name, Unread: strings.ToValidUTF8(unread, "\uFFFD"), Raw: strings.ToValidUTF8(raw, "\uFFFD")}
	}
	m.addParseError("%s: %v; recovered <%s> from %s", field, parseErr, address, clip(raw))
	return newAddress(m, field, raw, &mail.Address{Name: name, Address: address})
}

// oneDomain reports whether every address is on one registered domain.
func oneDomain(list []*mail.Address) bool {
	first, err := RegisteredDomain(addressDomain(list[0].Address))
	return err == nil && !slices.ContainsFunc(list, func(a *mail.Address) bool {
		rd, _ := RegisteredDomain(addressDomain(a.Address))
		return rd != first
	})
}

// recoverMailbox reads a mailbox net/mail rejects. The address is what the
// last "<" opens, closed or not, or a last word that has the only "@", without
// the spaces around it that some kits leave (#68). The name is the text
// before it. When the text in <> is no address, the name is kept for the name
// rules and that text returned as unread. With no "<", text that has an "@",
// decoded or not, may be the address itself, so it is no name.
//
// What is in quotes or a comment is not the address, as `"PayPal <service@paypal.com>"
// x@evil.net` is from evil.net, unless none can be read outside them.
func recoverMailbox(raw string) (name, address, unread string) {
	raw = strings.TrimRightFunc(raw, func(r rune) bool { return r == '<' || unicode.IsSpace(r) })
	name, address, unread = readMailbox(raw, blankQuoted(raw))
	if address == "" {
		if n, a, _ := readMailbox(raw, raw); a != "" {
			return n, a, ""
		}
	}
	return name, address, unread
}

// readMailbox is recoverMailbox with the address looked for in text, which is
// raw or raw with quotes and comments blanked.
func readMailbox(raw, text string) (name, address, unread string) {
	recoverName := func(phrase string) string {
		return decodeName(strings.Trim(strings.TrimSpace(phrase), `"`))
	}
	var phrase, spec string
	lt := strings.LastIndexByte(text, '<')
	switch {
	case lt >= 0:
		phrase, spec = raw[:lt], raw[lt+1:]
		if gt := strings.IndexByte(text[lt:], '>'); gt >= 0 {
			spec = raw[lt+1 : lt+gt]
		}
	case strings.Count(text, "@") == 1:
		text = strings.TrimRightFunc(text, unicode.IsSpace) // a comment after it
		word := 0                                           // where the last word starts
		if i := strings.LastIndexFunc(text, unicode.IsSpace); i >= 0 {
			_, n := utf8.DecodeRuneInString(text[i:])
			word = i + n
		}
		phrase, spec = raw[:word], raw[word:len(text)]
	case !strings.Contains(text, "@"):
		if name = recoverName(raw); strings.Contains(name, "@") {
			name = ""
		}
		return name, "", ""
	}
	a, err := addrParser.Parse("<" + strings.TrimSpace(spec) + ">")
	if err == nil {
		return recoverName(phrase), a.Address, ""
	}
	if lt >= 0 {
		return recoverName(phrase), "", spec
	}
	return "", "", ""
}

// blankQuoted returns s with each byte inside double quotes as "_" and each
// (comment) as spaces, so an index in one is an index in the other. A quote or
// parenthesis that nothing closes is plain text.
func blankQuoted(s string) string {
	b := []byte(s)
	open := -1 // where the open quote is
	for i := 0; i < len(b); i++ {
		switch {
		case s[i] == '"' && open < 0:
			open = i
		case s[i] == '"':
			for j := open + 1; j < i; j++ {
				b[j] = '_'
			}
			open = -1
		case s[i] == '\\' && open >= 0:
			i++ // the next character is quoted, even a quote
		}
	}
	var parens []int      // where each open parenthesis is
	var comments [][2]int // the outermost pairs so far
	for i, c := range b {
		switch {
		case c == '(':
			parens = append(parens, i)
		case c == ')' && len(parens) > 0:
			from := parens[len(parens)-1]
			parens = parens[:len(parens)-1]
			for len(comments) > 0 && comments[len(comments)-1][0] > from {
				comments = comments[:len(comments)-1] // inside this one
			}
			comments = append(comments, [2]int{from, i})
		}
	}
	for _, c := range comments {
		for i := c[0]; i <= c[1]; i++ {
			b[i] = ' '
		}
	}
	return string(b)
}

// decodeName decodes the encoded-words in a name one at a time, as
// Thunderbird does: a word that fails stays as written and the others are
// still decoded, so one bad word can't hide the name (#43). Whitespace
// between two encoded-words is dropped (RFC 2047 §6.2), even if one failed.
func decodeName(s string) string {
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
		b.WriteString(decodeWord(s[i : i+n]))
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
// padding is decoded in full.
func decodeWord(word string) string {
	parts := strings.Split(word, "?") // "=", charset, encoding, text, "="
	charset, _, _ := strings.Cut(parts[1], "*")
	if dec, err := addrParser.WordDecoder.Decode("=?" + charset + "?" + parts[2] + "?" + parts[3] + "?="); err == nil {
		return dec
	}
	if parts[2] == "B" || parts[2] == "b" {
		text := strings.ReplaceAll(parts[3], "=", "")
		if len(text)%4 == 1 {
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
		// next to other letters, but many mail clients decode it.
		Name:    decodeName(a.Name),
		Address: a.Address,
		Raw:     strings.ToValidUTF8(raw, "\uFFFD"),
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
