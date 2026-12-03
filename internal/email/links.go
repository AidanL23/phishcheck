package email

import (
	"strings"

	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"
)

// maxLinks caps the links kept per email. Real mail has tens; tens of
// thousands is an attempt to bloat the report or tie up the rules.
const maxLinks = 1000

// parseLinks fills m.Links from every HTML body. It must run before Parse's
// UTF-8 pass, because Href and Text come straight from the email.
func parseLinks(m *Message) {
	for _, body := range m.HTMLParts {
		links, err := extractHTMLLinks(body)
		if err != nil {
			// html.Parse only fails on a reader error, which a strings.Reader
			// never returns; recorded anyway instead of dropped silently.
			m.addParseError("HTML body: %v", err)
			continue
		}
		m.Links = append(m.Links, links...)
	}
	if len(m.Links) > maxLinks {
		m.addParseError("links: found %d, kept the first %d", len(m.Links), maxLinks)
		m.Links = m.Links[:maxLinks]
	}
}

// extractHTMLLinks returns every <a href>, <form action>, <img src> and
// <iframe src> in body, in document order. Empty attributes are skipped.
// Comments are never parsed as elements, so a link inside <!-- --> is ignored.
func extractHTMLLinks(body string) ([]Link, error) {
	// html.Parse is the browser's algorithm: it repairs broken markup the same
	// way the victim's mail client would, so we see the links they'd see.
	root, err := html.Parse(strings.NewReader(body))
	if err != nil {
		return nil, err
	}

	var links []Link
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
	return links, nil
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

// visibleText joins the text under n and collapses whitespace. Nodes are
// joined with no separator, because kits split a domain across tags
// (pay<b>pal</b><span>.com</span>) to dodge text matching, and a space
// would break it apart again.
func visibleText(n *html.Node) string {
	var b strings.Builder
	appendText(&b, n)
	return strings.Join(strings.Fields(b.String()), " ")
}

// appendText writes every text node under n to b, skipping <script> and
// <style>, whose contents a mail client never shows.
func appendText(b *strings.Builder, n *html.Node) {
	for c := range n.ChildNodes() {
		switch {
		case c.Type == html.TextNode:
			b.WriteString(c.Data)
		case c.Type == html.ElementNode && (c.DataAtom == atom.Script || c.DataAtom == atom.Style):
			// not visible
		default:
			appendText(b, c)
		}
	}
}
