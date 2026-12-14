package email

import (
	"errors"
	"fmt"
	"mime"
	"net"
	"net/mail"
	"net/textproto"
	"strings"

	"golang.org/x/net/html/charset"
	"golang.org/x/net/publicsuffix"
)

// addrParser decodes display names in any charset, not just the stdlib's
// UTF-8/ASCII/Latin-1. Stateless, so goroutines can share it.
var addrParser = mail.AddressParser{
	WordDecoder: &mime.WordDecoder{CharsetReader: charset.NewReaderLabel},
}

// parseAddresses fills From and ReplyTo from the raw headers. Decoding first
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
		m.From = parseFrom(m, froms[0])
	}

	// Every Reply-To header, so a second one can't hide an address.
	for _, raw := range h.Values("Reply-To") {
		m.ReplyTo = append(m.ReplyTo, parseReplyTo(m, raw)...)
	}
}

// parseFrom never returns nil, so a bad header still reaches the report.
func parseFrom(m *Message, raw string) *Address {
	a, err := addrParser.Parse(raw)
	if err != nil {
		return recoverAddress(m, "From", raw, err)
	}
	out := newAddress(m, "From", raw, a)
	out.Name = decodedNames([]*mail.Address{a}, raw)[0]
	return out
}

// parseReplyTo parses one Reply-To value, which may list several mailboxes.
func parseReplyTo(m *Message, raw string) []*Address {
	list, err := addrParser.ParseList(raw)
	if err != nil {
		return []*Address{recoverAddress(m, "Reply-To", raw, err)}
	}
	names := decodedNames(list, raw)
	out := make([]*Address, 0, len(list))
	for i, a := range list {
		addr := newAddress(m, "Reply-To", raw, a)
		addr.Name = names[i]
		out = append(out, addr)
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
			a.Name = decodeName(strings.Trim(strings.TrimSpace(raw[:lt]), `"`))
			m.addParseError("%s: %v; recovered <%s> from %s", field, parseErr, a.Address, clip(raw))
			return newAddress(m, field, raw, a)
		}
	}
	m.addParseError("%s: %v: %s", field, parseErr, clip(raw))
	return &Address{Raw: strings.ToValidUTF8(raw, "\uFFFD")}
}

// decodedNames returns the name of each address in list, parsed from raw, as a
// mail client shows it. net/mail leaves an encoded-word as is inside quotes
// (RFC 2047 §5) or next to other letters, but clients decode it. Decoding
// net/mail's name again would decode some words twice, so this parses raw with
// every encoded-word masked and decodes each name once.
func decodedNames(list []*mail.Address, raw string) []string {
	const mask = "=\uE000" // private use, so no real name has it
	names := make([]string, len(list))
	masked, err := addrParser.ParseList(strings.ReplaceAll(raw, "=?", mask))
	for i, a := range list {
		names[i] = a.Name
		if err != nil || len(masked) != len(list) {
			continue
		}
		// On an unknown charset, keep what net/mail could decode.
		if dec, err := addrParser.WordDecoder.DecodeHeader(strings.ReplaceAll(masked[i].Name, mask, "=?")); err == nil {
			names[i] = dec
		}
		names[i] = strings.ToValidUTF8(names[i], "\uFFFD")
	}
	return names
}

// decodeName decodes encoded-words, keeping the raw text if that fails.
func decodeName(s string) string {
	if dec, err := addrParser.WordDecoder.DecodeHeader(s); err == nil {
		s = dec
	}
	return strings.ToValidUTF8(s, "\uFFFD")
}

// newAddress fills the domain fields. A domain error is recorded, but the
// address is kept as evidence.
func newAddress(m *Message, field, raw string, a *mail.Address) *Address {
	out := &Address{
		// proto3 strings must be valid UTF-8, or proto.Marshal fails on Day 5.
		Name:    strings.ToValidUTF8(a.Name, "\uFFFD"),
		StdName: strings.ToValidUTF8(a.Name, "\uFFFD"),
		Address: a.Address,
		Raw:     strings.ToValidUTF8(raw, "\uFFFD"),
	}
	// Last '@', because a quoted local part can contain one:
	// "a@paypal.com"@evil.net belongs to evil.net.
	if at := strings.LastIndexByte(a.Address, '@'); at >= 0 {
		out.Domain = strings.TrimSuffix(strings.ToLower(a.Address[at+1:]), ".")
	}
	rd, err := RegisteredDomain(out.Domain)
	if err != nil {
		m.addParseError("%s: %s: %v", field, a.Address, err)
		return out
	}
	out.RegisteredDomain = rd
	return out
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
