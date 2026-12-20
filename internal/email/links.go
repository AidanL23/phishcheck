package email

import (
	"fmt"
	"net"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"
	"golang.org/x/net/publicsuffix"
	"golang.org/x/text/unicode/norm"
)

// maxLinks caps the links kept per email. Real mail has tens; tens of
// thousands is an attempt to bloat the report or tie up the rules.
const maxLinks = 1000

// bareURL finds http(s) URLs in plain text. (?i) because kits write HTTPS://
// and clients still link it. The class stops at whitespace, \p{Z} (Unicode
// spaces such as &nbsp;, which \s doesn't match in Go), quotes, angle brackets,
// ) and ]. The one "]" let through closes a bracketed IPv6 host (zone ID included), with or
// without a username before it. Go's regexp is RE2, so it runs in linear time on any input.
var bareURL = regexp.MustCompile(`(?i)https?://` +
	`(?:(?:[^\s\p{Z}<>"'\)\]\[/?#]*@)?\[[0-9a-z:.%_-]+\]|[^\s\p{Z}<>"'\)\]])` +
	`[^\s\p{Z}<>"'\)\]]*`)

// parseLinks fills m.Links from every body and sets each link's Host. It must
// run before Parse's UTF-8 pass, because everything here comes from the email.
func parseLinks(m *Message) {
	for _, body := range m.HTMLParts {
		links, text, err := extractHTMLLinks(body)
		if err != nil {
			// html.Parse gives up past 512 open elements. A mail client still
			// shows the links, so scan the tokens instead of skipping the body.
			m.addParseError("HTML body: %v", err)
			links, text = tokenizeHTMLLinks(body)
		}
		m.Links = append(m.Links, links...)
		m.Links = append(m.Links, extractTextLinks(text)...)
	}
	for _, body := range m.TextParts {
		m.Links = append(m.Links, extractTextLinks(body)...)
	}

	if len(m.Links) > maxLinks {
		m.addParseError("links: found %d, kept at most %d", len(m.Links), maxLinks)
		m.Links = capLinks(m.Links)
	}

	// Index with i so Host is set on the stored link, not a copy.
	for i := range m.Links {
		u, err := ParseURL(m.Links[i].Href)
		if err != nil {
			// Still a link the victim can click; the analyst should know the
			// URL rules couldn't check it.
			m.addParseError("link: unparseable URL %s", clip(m.Links[i].Href))
			continue
		}
		m.Links[i].Host = hostOf(u)
	}
}

// capLinks cuts links to maxLinks so padding can't choose what is dropped:
// exact repeats go first, then anchors and forms (what the reader acts on) are
// kept ahead of the rest, and images and image-map areas last.
func capLinks(links []Link) []Link {
	seen := make(map[Link]bool, len(links))
	links = slices.DeleteFunc(links, func(l Link) bool {
		repeat := seen[l]
		seen[l] = true
		return repeat
	})
	rank := func(l Link) int {
		switch l.Source {
		case SourceHTMLAnchor, SourceHTMLForm:
			return 0
		case SourceHTMLImg, SourceHTMLArea:
			return 2
		}
		return 1
	}
	slices.SortStableFunc(links, func(a, b Link) int { return rank(a) - rank(b) })
	return links[:min(len(links), maxLinks)]
}

// cleanHref is the first part of ParseURL: href without the characters a
// browser drops, and with "\" as "/" in http URLs. web is whether it is one.
func cleanHref(href string) (cleaned, scheme string, web bool) {
	href = strings.TrimFunc(href, func(r rune) bool { return r <= ' ' })
	href = tabsAndNewlines.Replace(href)

	// Before looking for the host: "\" ends it, so http://evil.net\@good.com
	// goes to evil.net.
	scheme = urlScheme.FindString(href)
	web = strings.EqualFold(scheme, "http:") || strings.EqualFold(scheme, "https:")
	if web {
		end := strings.IndexAny(href, "?#")
		if end < 0 {
			end = len(href)
		}
		href = strings.ReplaceAll(href[:end], `\`, "/") + href[end:]
	}
	return href, scheme, web
}

// ParseURL is url.Parse for an href as a browser reads it. url.Parse rejects
// several things a browser opens, which would leave the link with no Host and
// every URL rule silent. As browsers do, it trims control characters and
// spaces from the ends, deletes tabs and newlines, reads "\" as "/" in http
// URLs, decodes escaped letters in the host, and escapes stray bytes before
// "@" and after the host. A host that is still invalid stays an error, as is
// one that only folds into an invalid one.
func ParseURL(href string) (*url.URL, error) {
	href, scheme, web := cleanHref(href)

	var b strings.Builder
	b.WriteString(scheme)
	rest := href[len(scheme):]
	// Browsers skip every slash after http: and open http:host, http:/host and
	// http:///host as http://host. url.Parse gives none of them a host.
	if web {
		rest = "//" + strings.TrimLeft(rest, "/")
	}
	if after, ok := strings.CutPrefix(rest, "//"); ok {
		authority := after
		rest = ""
		if i := strings.IndexAny(after, "/?#"); i >= 0 {
			authority, rest = after[:i], after[i:]
		}
		b.WriteString("//")
		if i := strings.LastIndexByte(authority, '@'); i >= 0 {
			escapeUserinfo(&b, authority[:i])
			b.WriteByte('@')
			authority = authority[i+1:]
		}
		b.WriteString(decodeHost(authority))
	}

	for i := 0; i < len(rest); i++ {
		switch c := rest[i]; {
		case c < ' ' || c == 0x7f || c == '%' && !isEscape(rest[i:]):
			fmt.Fprintf(&b, "%%%02X", c)
		default:
			b.WriteByte(c)
		}
	}
	u, err := url.Parse(b.String())
	if err != nil {
		return nil, err
	}
	// url.Parse passes a fullwidth "／" or "＠" as part of the host. A browser
	// folds it to "/" or "@" there and refuses the URL.
	if h := u.Hostname(); !strings.ContainsAny(h, forbiddenInHost) && strings.ContainsAny(foldHost(h), forbiddenInHost) {
		return nil, fmt.Errorf("parse %q: forbidden character in host", href)
	}
	return u, nil
}

// forbiddenInHost are characters that can't be part of a domain name.
const forbiddenInHost = " #/:<>?@[\\]^|%"

// ignoredInHost are the characters a browser deletes from a host before using
// it (UTS #46 "ignored"): soft hyphen, zero-width space, variation selectors
// and other invisibles. TestIgnoredInHost checks the list against idna.
var ignoredInHost = &unicode.RangeTable{
	R16: []unicode.Range16{
		{0x00AD, 0x00AD, 1}, {0x034F, 0x034F, 1}, {0x115F, 0x1160, 1}, {0x17B4, 0x17B5, 1},
		{0x180B, 0x180F, 1}, {0x200B, 0x200B, 1}, {0x2060, 0x2064, 1}, {0x206A, 0x206F, 1},
		{0x3164, 0x3164, 1}, {0xFE00, 0xFE0F, 1}, {0xFEFF, 0xFEFF, 1}, {0xFFA0, 0xFFA0, 1},
	},
	R32: []unicode.Range32{
		{0x1BCA0, 0x1BCA3, 1}, {0x1D173, 0x1D17A, 1}, {0xE0100, 0xE01EF, 1},
	},
	LatinOffset: 1,
}

// foldHost maps host the way a browser does before using it: invisible
// characters are deleted, NFKC turns
// fullwidth and other compatibility forms into plain characters, and the
// ideographic full stop separates labels like "." does. NFKC also turns the
// halfwidth full stop (U+FF61) into the ideographic one.
func foldHost(host string) string {
	host = strings.Map(func(r rune) rune {
		if unicode.Is(ignoredInHost, r) {
			return -1
		}
		return r
	}, host)
	return strings.ReplaceAll(norm.NFKC.String(host), "\u3002", ".")
}

// urlScheme matches a leading "scheme:" as RFC 3986 spells it.
var urlScheme = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9+.-]*:`)

// escapeUserinfo writes s with every byte url.Parse rejects before "@"
// percent-encoded. Parse decodes them again, so the username reads as written.
func escapeUserinfo(b *strings.Builder, s string) {
	for i := 0; i < len(s); i++ {
		c := s[i]
		allowed := isAlnum(c) || strings.IndexByte("-._~!$&'()*+,;=:@", c) >= 0 || isEscape(s[i:])
		if allowed {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(b, "%%%02X", c)
		}
	}
}

// decodeHost turns escaped letters, digits, "-" and "." in a host back into
// characters: url.Parse rejects paypa%6C.com, a browser opens paypal.com.
// Other escapes stay, so a "%2F" can't move where the host ends.
func decodeHost(hostport string) string {
	if strings.HasPrefix(hostport, "[") {
		return hostport // in an IPv6 host, "%25" starts the zone
	}
	host, port, hasPort := strings.Cut(hostport, ":")
	host = escapedByte.ReplaceAllStringFunc(host, func(esc string) string {
		n, err := strconv.ParseUint(esc[1:], 16, 8)
		if c := byte(n); err == nil && (isAlnum(c) || c == '-' || c == '.') {
			return string(c)
		}
		return esc
	})
	if hasPort {
		return host + ":" + port
	}
	return host
}

var escapedByte = regexp.MustCompile(`%[0-9a-fA-F]{2}`)

// isEscape reports whether s starts with a well-formed "%XX".
func isEscape(s string) bool {
	return len(s) >= 3 && s[0] == '%' && isHex(s[1]) && isHex(s[2])
}

func isAlnum(c byte) bool {
	return '0' <= c && c <= '9' || 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z'
}

var tabsAndNewlines = strings.NewReplacer("\t", "", "\n", "", "\r", "")

func isHex(c byte) bool {
	return '0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F'
}

// hostOf folds and lowercases the hostname and drops a trailing dot, so it is
// the name a browser looks up: "PayPal.com." and "ｐａｙｐａｌ。com" are both
// "paypal.com". Hostname() already strips the port and IPv6 brackets.
func hostOf(u *url.URL) string {
	return strings.TrimSuffix(strings.ToLower(foldHost(u.Hostname())), ".")
}

// extractTextLinks returns each bare URL in s once, with trailing sentence
// punctuation trimmed ("see https://x.com/a." means https://x.com/a). It
// stops one past the cap, so a huge body can't allocate millions of links;
// parseLinks then reports the overflow. Repeats don't count toward that,
// or padding with one URL would hide every URL after it.
func extractTextLinks(s string) []Link {
	var links []Link
	seen := make(map[string]bool)
	for len(links) <= maxLinks {
		loc := bareURL.FindStringIndex(s)
		if loc == nil {
			break
		}
		u := strings.TrimRight(s[loc[0]:loc[1]], ".,;:!?")
		s = s[loc[1]:]
		if !seen[u] {
			seen[u] = true
			links = append(links, Link{Href: u, Source: SourceText})
		}
	}
	return links
}

// URLs returns each absolute URL in m once, in first-seen order, spelled as
// it first appeared in the email (that spelling is the evidence). Duplicates
// are matched on the normalized form, so HTTPS://PayPal.com:443/x and
// https://paypal.com/x count once. The report's urls field is set from this.
//
// Each URL is clipped to MaxURLBytes. Dedupe runs on the full URL, so two
// long URLs that differ only after the cut are both kept and look the same.
func (m *Message) URLs() []string {
	seen := make(map[string]bool, len(m.Links))
	var out []string
	for _, l := range m.Links {
		key, ok := normalize(l.Href)
		if !ok || seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, Clip(l.Href, MaxURLBytes))
	}
	return out
}

// normalize returns the dedupe key for href: scheme and host lowercased,
// trailing dot and default port dropped. ok is false for hrefs with no host
// (mailto:, cid:, relative), which aren't URLs an analyst would block.
func normalize(href string) (key string, ok bool) {
	u, err := ParseURL(href)
	if err != nil {
		// Keep an unparseable http(s) URL, keyed as written: a URL Go can't
		// parse is no less clickable in a mail client.
		lower := strings.ToLower(href)
		return href, strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://")
	}
	if u.Host == "" {
		return "", false
	}

	host, port := hostOf(u), u.Port()
	if (u.Scheme == "http" && port == "80") || (u.Scheme == "https" && port == "443") {
		port = ""
	}
	switch {
	case port != "":
		u.Host = net.JoinHostPort(host, port) // adds IPv6 brackets itself
	case strings.Contains(host, ":"):
		u.Host = "[" + host + "]" // bare IPv6 needs its brackets back
	default:
		u.Host = host
	}
	return u.String(), true // url.Parse already lowercased the scheme
}

// extractHTMLLinks returns every <a href>, <area href>, <form action>,
// <img src> and <iframe src> in body, in document order, plus the body's text outside
// any <a> for the bare-URL scan. Empty attributes are skipped. Comments are
// never parsed as elements, so a link inside <!-- --> is ignored.
func extractHTMLLinks(body string) (links []Link, text string, err error) {
	// html.Parse is the browser's algorithm: it repairs broken markup the same
	// way the victim's mail client would, so we see the links they'd see.
	root, err := html.Parse(strings.NewReader(body))
	if err != nil {
		return nil, "", err
	}

	for n := range root.Descendants() {
		if n.Type != html.ElementNode {
			continue
		}
		// DataAtom matches tag names case-insensitively, so <A HREF> counts.
		l, ok := elementLink(n.DataAtom, n.Attr)
		if !ok {
			continue
		}
		if l.Source == SourceHTMLAnchor {
			l.Text, l.Joined, l.Glued, l.Touching, l.Apart = visibleText(n)
		}
		links = append(links, l)
	}

	var b strings.Builder
	appendText(&b, root, true)
	return links, b.String(), nil
}

// elementLink returns the link a start tag carries, if any. Text is left for
// the caller.
func elementLink(tag atom.Atom, attrs []html.Attribute) (Link, bool) {
	var key, source string
	switch tag {
	case atom.A:
		key, source = "href", SourceHTMLAnchor
	case atom.Area: // a clickable region of an image map
		key, source = "href", SourceHTMLArea
	case atom.Form:
		key, source = "action", SourceHTMLForm
	case atom.Img:
		key, source = "src", SourceHTMLImg
	case atom.Iframe:
		key, source = "src", SourceHTMLIframe
	default:
		return Link{}, false
	}
	// <a> without href is an anchor target, not a link.
	href := strings.TrimSpace(attr(attrs, key))
	return Link{Href: href, Source: source}, href != ""
}

// attr returns the attribute key, or "". The parser lowercases keys and
// decodes entities, so &amp; in an href is already &.
func attr(attrs []html.Attribute, key string) string {
	for _, a := range attrs {
		if a.Namespace == "" && a.Key == key {
			return a.Val
		}
	}
	return ""
}

// tokenizeHTMLLinks is extractHTMLLinks for a body html.Parse rejects. The
// tokenizer keeps no element stack, so nesting depth can't stop it.
func tokenizeHTMLLinks(body string) (links []Link, text string) {
	var outside, inside strings.Builder
	open := -1         // index of the anchor whose text is being read, or -1
	var skip atom.Atom // set inside <script> or <style>
	// For each block element open in the anchor, whether its style draws it
	// inline: an end tag has no attributes to tell.
	var inline []bool

	closeAnchor := func() {
		if open >= 0 {
			l := &links[open]
			l.Text, l.Joined, l.Glued, l.Touching, l.Apart = readings(inside.String())
			open, inline = -1, inline[:0]
			inside.Reset()
		}
	}

	z := html.NewTokenizer(strings.NewReader(body))
	for {
		switch z.Next() {
		case html.ErrorToken: // end of input
			closeAnchor()
			return links, outside.String()
		case html.StartTagToken, html.SelfClosingTagToken:
			t := z.Token()
			if t.DataAtom == atom.Script || t.DataAtom == atom.Style {
				skip = t.DataAtom
			}
			if open >= 0 && blockTags[t.DataAtom] {
				drawn := drawnInline(t.DataAtom, t.Attr)
				if !voidBlock(t.DataAtom) {
					inline = append(inline, drawn)
				}
				if !drawn {
					inside.WriteByte(blockGap) // as in appendText
				}
			}
			if t.DataAtom == atom.A {
				closeAnchor() // anchors don't nest
			}
			if l, ok := elementLink(t.DataAtom, t.Attr); ok {
				links = append(links, l)
				if l.Source == SourceHTMLAnchor {
					open = len(links) - 1
				}
			}
		case html.EndTagToken:
			t := z.Token()
			if open >= 0 && blockTags[t.DataAtom] {
				drawn := false
				if n := len(inline); n > 0 && !voidBlock(t.DataAtom) {
					drawn, inline = inline[n-1], inline[:n-1]
				}
				if !drawn {
					inside.WriteByte(blockGap) // as in appendText
				}
			}
			switch t.DataAtom {
			case atom.A:
				closeAnchor()
			case skip:
				skip = 0
			}
		case html.TextToken:
			switch {
			case skip != 0:
			case open >= 0:
				inside.WriteString(strings.ReplaceAll(string(z.Text()), string(blockGap), ""))
			default:
				outside.Write(z.Text())
				outside.WriteByte(' ')
			}
		}
	}
}

// visibleText joins the text under an anchor and collapses whitespace. Nodes
// inside inline tags are joined with no separator, because kits split a
// domain across tags (pay<b>pal</b><span>.com</span>) to dodge text matching,
// and a space would break it apart again. A block element such as <div>, <td>
// or <br> usually starts a new line or cell on screen, so text gets a space
// there: otherwise "month.</div><div>Read" reads as the domain month.read
// (issue #50). But CSS can draw blocks inline, and table cells touch, so
// joined and glued are readings without some or all of those spaces (see
// readings). A link nested inside n keeps its own text.
func visibleText(n *html.Node) (text, joined, glued, touching, apart string) {
	var b strings.Builder
	appendText(&b, n, false)
	return readings(b.String())
}

// blockGap marks a block tag's edge in anchor text. The parser drops NUL from
// text, and the tokenizer path removes it, so an email can't write one.
const blockGap = '\x00'

// readings returns raw with whitespace collapsed, once with a space at each
// blockGap and once joined where the text plainly runs on: the next block
// starts with a dot or hyphen, the last one ends with a hyphen, one word
// goes on a domain or address after its dot, or a label is split
// ("www.irs.g</div><div>ov"). CSS can
// draw "portal.acme</div><div>.com" on one line, but "shipped.</div><div>UPS"
// and "month.</div><div>Read" are two sentences, not shipped.ups and
// month.read (#50 and its review). glued has no gap at any block tag, as main
// read anchor text, for "www.payp</div><div>al.com", and touching also drops
// the whitespace at block edges, which cells draw as nothing
// ("payp</td>\n<td>al.com") but inline blocks as a space; the rules trust
// both only for a brand's own domain. Each is "" when it is one before it.
// apart lists the domains joined would be without the lone words it pulled
// in (see apartWords), which the rules also trust for a brand's only.
func readings(raw string) (text, joined, glued, touching, apart string) {
	text = strings.Join(strings.Fields(strings.ReplaceAll(raw, string(blockGap), " ")), " ")
	if !strings.ContainsRune(raw, blockGap) {
		return text, "", "", "", ""
	}
	glued = strings.Join(strings.Fields(strings.ReplaceAll(raw, string(blockGap), "")), " ")
	var b, t strings.Builder // joined and touching
	gap := false             // a blockGap since the last text written
	lastDot := -1            // where in b the last dot is
	wordStart := 0           // where in b the last word starts
	alone := true            // that word starts at a block, not after a space in one
	// The spaces written between lone dotless words a block may have cut
	// one word into ("payp</div><div>al.c"), since chainStart, and those
	// to take out again.
	var cuts, drop []int
	chainStart := 0
	var pulled []int // where each word that pulled cut words back in starts
	for piece := range strings.SplitSeq(raw, string(blockGap)) {
		// Whitespace at a block's edge or between blocks draws nothing, so
		// "paypal</td>\n<td>.com" joins as "paypal</td><td>.com" does.
		piece = strings.TrimSpace(piece)
		if piece == "" {
			gap = true
			continue
		}
		t.WriteString(piece)
		if gap {
			last, _ := utf8.DecodeLastRuneInString(b.String())
			first, _ := utf8.DecodeRuneInString(piece)
			// After a dot, one word is the rest of a domain or address
			// being written (see domainSoFar): "www.paypal.</div><div>com",
			// "185.220.</td><td>101.4". A sentence goes on with more words
			// ("heures.</p><p>se connecter") or a capital ("month.</div>
			// <div>Read", "30s.</div><div>How?"), or ends in a word that is
			// no domain ("Mutual.</td><td>185.220.101.4"), so it stays apart
			// (reviews of PR #53).
			tld := last == '.' && !strings.ContainsFunc(piece, unicode.IsSpace) && domainSoFar(b.String()[wordStart:], first, alone)
			// Inside a label still being written: "www.irs.g</div><div>ov".
			// Not after a whole TLD ("mercadopago.com</div><div>paypal"), a
			// path or a word with no dot ("Visit</div><div>example.com"),
			// which main joined into visitexample.com (review of PR #53).
			// A TLD goes on too while it makes a longer one:
			// "paypal.c</div><div>o</div><div>m" is .com, not .co.
			label := b.String()[lastDot+1:]
			inLabel := lastDot >= 0 && letterOrDigit(last) && letterOrDigit(first) && (openLabel(label, first) || grownTLD(label, piece))
			if inLabel && len(cuts) > 0 {
				// Then the words cut before it are this one too:
				// "payp</div><div>al.c</div><div>om" is paypal.com, not
				// al.com, and "18</td><td>5.220.1</td><td>01.4" an address.
				drop, pulled = append(drop, cuts...), append(pulled, chainStart)
				cuts, wordStart = cuts[:0], chainStart
			}
			if first != '.' && first != '-' && last != '-' && !tld && !inLabel {
				// Letters cut from letters or digits from digits: "Visit"
				// then "185.220.1" are two words.
				sameKind := unicode.IsLetter(last) && unicode.IsLetter(first) || unicode.IsDigit(last) && unicode.IsDigit(first)
				if !alone || !sameKind || strings.Contains(b.String()[wordStart:], ".") {
					cuts = cuts[:0]
				} else if len(cuts) == 0 || b.Len()-chainStart > 253 { // no domain is longer
					cuts, chainStart = append(cuts[:0], b.Len()), wordStart
				} else {
					cuts = append(cuts, b.Len())
				}
				b.WriteByte(' ')
				wordStart, alone = b.Len(), true
			}
		}
		if i := strings.LastIndexByte(piece, '.'); i >= 0 {
			lastDot = b.Len() + i
		}
		if i := strings.LastIndexFunc(piece, unicode.IsSpace); i >= 0 {
			_, n := utf8.DecodeRuneInString(piece[i:])
			wordStart, alone, cuts = b.Len()+i+n, false, cuts[:0]
		}
		b.WriteString(piece)
		gap = true
	}
	s := b.String()
	if len(drop) > 0 {
		apart = apartWords(s, drop, pulled)
		var j strings.Builder
		from := 0
		for _, i := range drop {
			j.WriteString(s[from:i])
			from = i + 1
		}
		j.WriteString(s[from:])
		s = j.String()
	}
	joined = strings.Join(strings.Fields(s), " ")
	touching = strings.Join(strings.Fields(t.String()), " ")
	if touching == text || touching == joined || touching == glued {
		touching = ""
	}
	if joined == text {
		joined = ""
	}
	if glued == text || glued == joined {
		glued = ""
	}
	return text, joined, glued, touching, apart
}

// maxApart caps the words apartWords returns, so a huge anchor can't make
// one per cut: each copies up to 253 bytes.
const maxApart = 20

// apartWords returns a line for each word in s that pulled cut words back
// in, starting at pulled: the word as joined, then the word from after each
// of its cuts, longest first, with drop taken out. A lone word before a
// split label may be the domain's start ("payp</div><div>al.c</div><div>om")
// or a word of its own ("Visit</div><div>paypal.c</div><div>om", "Click
// </div><div>here</div><div>paypal.c</div><div>om"), and nothing in the text
// tells which, so joined takes them all and these are the rest: paypal.com
// then al.com, Visitpaypal.com then paypal.com (review of PR #53). The
// joined word comes first so the rules can see what the others are part
// of. At most maxApart words, each cut to 253 bytes, the longest a domain
// can be.
func apartWords(s string, drop, pulled []int) string {
	var lines []string
	n := 0 // words so far
	for k, start := range pulled {
		end := len(s)
		if k+1 < len(pulled) {
			end = pulled[k+1]
		}
		words := []string{wordAt(s, drop, start)}
		for i, _ := slices.BinarySearch(drop, start); i < len(drop) && drop[i] < end && n+len(words) < maxApart; i++ {
			words = append(words, wordAt(s, drop, drop[i]+1))
		}
		lines = append(lines, strings.Join(words, " "))
		if n += len(words); n == maxApart {
			break
		}
	}
	return strings.Join(lines, "\n")
}

// wordAt returns the word in s starting at from, with the cuts in drop
// taken out, cut to 253 bytes.
func wordAt(s string, drop []int, from int) string {
	var w strings.Builder
	next, _ := slices.BinarySearch(drop, from) // the next cut to take out
	for j := from; j < len(s); {
		if next < len(drop) && j == drop[next] {
			j, next = j+1, next+1
			continue
		}
		r, n := utf8.DecodeRuneInString(s[j:])
		if unicode.IsSpace(r) || w.Len()+n > 253 {
			break
		}
		w.WriteString(s[j : j+n])
		j += n
	}
	return w.String()
}

// appendText writes the text under n to b, skipping <script> and <style>,
// whose contents a mail client never shows. It also skips nested links, so
// each text node is copied for one anchor only; otherwise nesting grows memory
// with links times text. With bodyScan set it skips every <a> subtree (anchor
// text is already Link.Text, not a URL to report) and puts a space after each
// text node, so URLs on separate lines ("a.com<br>b.com") don't merge into
// one match.
func appendText(b *strings.Builder, n *html.Node, bodyScan bool) {
	for c := range n.ChildNodes() {
		switch {
		case c.Type == html.TextNode && !bodyScan:
			b.WriteString(strings.ReplaceAll(c.Data, string(blockGap), ""))
		case c.Type == html.TextNode:
			b.WriteString(c.Data)
			if bodyScan {
				b.WriteByte(' ')
			}
		case c.Type == html.ElementNode && (c.DataAtom == atom.Script || c.DataAtom == atom.Style):
			// not visible
		case c.Type == html.ElementNode && c.DataAtom == atom.A && (bodyScan || attr(c.Attr, "href") != ""):
			// anchor text: handled by that anchor's visibleText
		case c.Type == html.ElementNode && blockTags[c.DataAtom] && !drawnInline(c.DataAtom, c.Attr):
			gap := byte(blockGap)
			if bodyScan {
				gap = ' '
			}
			b.WriteByte(gap)
			appendText(b, c, bodyScan)
			b.WriteByte(gap)
		default:
			appendText(b, c, bodyScan)
		}
	}
}

// blockTags are the elements a mail client draws on their own line or in
// their own cell, so text on either side of them never reads as one word.
var blockTags = map[atom.Atom]bool{
	atom.Address: true, atom.Article: true, atom.Aside: true, atom.Blockquote: true,
	atom.Br: true, atom.Center: true, atom.Dd: true, atom.Div: true, atom.Dl: true,
	atom.Dt: true, atom.Fieldset: true, atom.Figcaption: true, atom.Figure: true,
	atom.Footer: true, atom.Form: true, atom.H1: true, atom.H2: true, atom.H3: true,
	atom.H4: true, atom.H5: true, atom.H6: true, atom.Header: true, atom.Hr: true,
	atom.Li: true, atom.Main: true, atom.Nav: true, atom.Ol: true, atom.P: true,
	atom.Pre: true, atom.Section: true, atom.Table: true, atom.Tbody: true,
	atom.Td: true, atom.Tfoot: true, atom.Th: true, atom.Thead: true, atom.Tr: true,
	atom.Ul: true,
}

// drawnInline reports whether a block element's style attribute draws it
// inline ("display:inline", "display: inline-block"), so its text runs on
// from the text beside it, as "s" and "potify.com" draw spotify.com (review
// of PR #53). CSS from a class or a <style> sheet isn't read. A <br> or <hr>
// breaks the line whatever its style.
func drawnInline(a atom.Atom, attrs []html.Attribute) bool {
	if voidBlock(a) {
		return false
	}
	display := ""
	for decl := range strings.SplitSeq(attr(attrs, "style"), ";") {
		if name, value, ok := strings.Cut(decl, ":"); ok && strings.EqualFold(strings.TrimSpace(name), "display") {
			display = strings.ToLower(strings.TrimSpace(value)) // the last one wins
		}
	}
	return strings.HasPrefix(display, "inline")
}

// voidBlock reports whether a is a block tag with no end tag.
func voidBlock(a atom.Atom) bool { return a == atom.Br || a == atom.Hr }

func letterOrDigit(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) }

// domainSoFar reports whether word, which ends in a dot, is a domain or
// address being written that a word starting with next goes on: one with a
// dot already ("www.paypal.", "185.220."), or, alone in its block, digits
// before digits ("185." then "220") or a label before a lowercase word
// ("Secure-paypal." then "com"). A sentence ends a block of more words
// ("Rated 3.", "Your order has shipped.") or is no label before the number
// ("Mutual." then "185.220.101.4").
func domainSoFar(word string, next rune, alone bool) bool {
	w := strings.TrimSuffix(word, ".")
	if w == "" || len(w) > 253 {
		return false // no domain is longer, which also keeps this check cheap
	}
	if strings.Contains(w, ".") {
		return unicode.IsLower(next) || unicode.IsDigit(next)
	}
	if !alone {
		return false
	}
	digits := !strings.ContainsFunc(w, func(r rune) bool { return !unicode.IsDigit(r) })
	label := !strings.ContainsFunc(w, func(r rune) bool { return !letterOrDigit(r) && r != '-' })
	return digits && unicode.IsDigit(next) || label && unicode.IsLower(next)
}

// grownTLD reports whether label, a whole TLD, and the label piece starts
// with make a longer one: "co" and "m".
func grownTLD(label, piece string) bool {
	end := strings.IndexFunc(piece, func(r rune) bool { return !letterOrDigit(r) && r != '-' })
	if end < 0 {
		end = len(piece)
	}
	if len(label)+end > 63 {
		return false // no label is longer, which also keeps this check cheap
	}
	_, icann := publicsuffix.PublicSuffix(strings.ToLower(label + piece[:end]))
	return icann
}

// openLabel reports whether label, the text after a word's last dot, is a
// domain label still being written that next goes on: letters, digits and
// hyphens that are not a whole top-level domain already. "x.com/login" ends
// in a path, and only a digit goes on an address's number: "185.220.101.4"
// then "com" or "UPS" are two words.
func openLabel(label string, next rune) bool {
	if len(label) > 63 || strings.ContainsFunc(label, func(r rune) bool { return !letterOrDigit(r) && r != '-' }) {
		return false // no label is longer, which also keeps this check cheap
	}
	if !unicode.IsDigit(next) && !strings.ContainsFunc(label, func(r rune) bool { return !unicode.IsDigit(r) }) {
		return false
	}
	_, icann := publicsuffix.PublicSuffix(strings.ToLower(label))
	return !icann
}
