package email

import (
	"net"
	"net/url"
	"regexp"
	"strings"

	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"
)

// maxLinks caps the links kept per email. Real mail has tens; tens of
// thousands is an attempt to bloat the report or tie up the rules.
const maxLinks = 1000

// bareURL finds http(s) URLs in plain text. (?i) because kits write HTTPS://
// and clients still link it. The class stops at whitespace, \p{Z} (Unicode
// spaces such as &nbsp;, which \s doesn't match in Go), quotes, angle brackets,
// ) and ]. Go's regexp is RE2, so it runs in linear time on any input.
var bareURL = regexp.MustCompile(`(?i)https?://[^\s\p{Z}<>"'\)\]]+`)

// parseLinks fills m.Links from every body and sets each link's Host. It must
// run before Parse's UTF-8 pass, because everything here comes from the email.
func parseLinks(m *Message) {
	for _, body := range m.HTMLParts {
		links, text, err := extractHTMLLinks(body)
		if err != nil {
			// html.Parse only fails on a reader error, which a strings.Reader
			// never returns; recorded anyway instead of dropped silently.
			m.addParseError("HTML body: %v", err)
			continue
		}
		m.Links = append(m.Links, links...)
		m.Links = append(m.Links, extractTextLinks(text)...)
	}
	for _, body := range m.TextParts {
		m.Links = append(m.Links, extractTextLinks(body)...)
	}

	if len(m.Links) > maxLinks {
		m.addParseError("links: found %d, kept the first %d", len(m.Links), maxLinks)
		m.Links = m.Links[:maxLinks]
	}

	// Index with i so Host is set on the stored link, not a copy.
	for i := range m.Links {
		u, err := url.Parse(m.Links[i].Href)
		if err != nil {
			// Still a link the victim can click; the analyst should know the
			// URL rules couldn't check it.
			m.addParseError("link: unparseable URL %s", clip(m.Links[i].Href))
			continue
		}
		m.Links[i].Host = hostOf(u)
	}
}

// hostOf lowercases the hostname and drops a trailing dot: "PayPal.com." is
// the same site as "paypal.com", and the dot would defeat domain comparisons.
// Hostname() already strips the port and IPv6 brackets.
func hostOf(u *url.URL) string {
	return strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
}

// extractTextLinks returns the bare URLs in s, with trailing sentence
// punctuation trimmed ("see https://x.com/a." means https://x.com/a).
// FindAllString stops one past the cap, so a huge body can't allocate
// millions of matches; parseLinks then reports the overflow.
func extractTextLinks(s string) []Link {
	var links []Link
	for _, u := range bareURL.FindAllString(s, maxLinks+1) {
		links = append(links, Link{Href: strings.TrimRight(u, ".,;:!?"), Source: SourceText})
	}
	return links
}

// URLs returns each absolute URL in m once, in first-seen order, spelled as
// it first appeared in the email (that spelling is the evidence). Duplicates
// are matched on the normalized form, so HTTPS://PayPal.com:443/x and
// https://paypal.com/x count once. Day 5 sets Report.urls from this.
func (m *Message) URLs() []string {
	seen := make(map[string]bool, len(m.Links))
	var out []string
	for _, l := range m.Links {
		key, ok := normalize(l.Href)
		if !ok || seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, l.Href)
	}
	return out
}

// normalize returns the dedupe key for href: scheme and host lowercased,
// trailing dot and default port dropped. ok is false for hrefs with no host
// (mailto:, cid:, relative), which aren't URLs an analyst would block.
func normalize(href string) (key string, ok bool) {
	u, err := url.Parse(href)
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

// extractHTMLLinks returns every <a href>, <form action>, <img src> and
// <iframe src> in body, in document order, plus the body's text outside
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
		var key, source string
		switch n.DataAtom {
		case atom.A:
			key, source = "href", SourceHTMLAnchor
		case atom.Form:
			key, source = "action", SourceHTMLForm
		case atom.Img:
			key, source = "src", SourceHTMLImg
		case atom.Iframe:
			key, source = "src", SourceHTMLIframe
		default:
			continue
		}

		href := strings.TrimSpace(attr(n, key))
		if href == "" {
			continue // <a> without href is an anchor target, not a link
		}
		l := Link{Href: href, Source: source}
		if source == SourceHTMLAnchor {
			l.Text = visibleText(n)
		}
		links = append(links, l)
	}

	var b strings.Builder
	appendText(&b, root, true)
	return links, b.String(), nil
}

// attr returns n's attribute key, or "". The parser lowercases keys and
// decodes entities, so &amp; in an href is already &.
func attr(n *html.Node, key string) string {
	for _, a := range n.Attr {
		if a.Namespace == "" && a.Key == key {
			return a.Val
		}
	}
	return ""
}

// visibleText joins the text under an anchor and collapses whitespace. Nodes
// are joined with no separator, because kits split a domain across tags
// (pay<b>pal</b><span>.com</span>) to dodge text matching, and a space
// would break it apart again.
func visibleText(n *html.Node) string {
	var b strings.Builder
	appendText(&b, n, false)
	return strings.Join(strings.Fields(b.String()), " ")
}

// appendText writes the text under n to b, skipping <script> and <style>,
// whose contents a mail client never shows. With bodyScan set it also skips
// <a> subtrees (anchor text is already Link.Text, not a URL to report) and
// puts a space after each text node, so URLs on separate lines
// ("a.com<br>b.com") don't merge into one match.
func appendText(b *strings.Builder, n *html.Node, bodyScan bool) {
	for c := range n.ChildNodes() {
		switch {
		case c.Type == html.TextNode:
			b.WriteString(c.Data)
			if bodyScan {
				b.WriteByte(' ')
			}
		case c.Type == html.ElementNode && (c.DataAtom == atom.Script || c.DataAtom == atom.Style):
			// not visible
		case bodyScan && c.Type == html.ElementNode && c.DataAtom == atom.A:
			// anchor text: handled by visibleText
		default:
			appendText(b, c, bodyScan)
		}
	}
}
