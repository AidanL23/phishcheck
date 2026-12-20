// Package email turns a raw .eml into a neutral Message that rules can inspect.
package email

// Message is everything the rules are allowed to see. Rules never touch raw
// bytes or MIME, so a rule test can build a Message literal by hand.
// Parse guarantees every string field is valid UTF-8 (see stringFields).
type Message struct {
	From        *Address      // nil if there is no From header
	ReplyTo     []*Address    // empty if there is no Reply-To header
	ReturnPath  *Address      // the topmost Return-Path; nil if there is none or it is the null <>
	Subject     string        // encoded-words decoded
	Received    []ReceivedHop // header order: index 0 is the most recent hop
	AuthResults []AuthResult  // one per Authentication-Results header, header order
	TextParts   []string      // decoded text/plain bodies
	HTMLParts   []string      // decoded text/html bodies
	Links       []Link        // URLs found, not deduped except repeats within one text scan; never fetched
	Attachments []Attachment  // metadata only; content bytes are never kept
	ParseErrors []string      // non-fatal problems, surfaced as INFO findings
	RawSHA256   string        // hex SHA-256 of the exact bytes submitted

	unwrapped map[string]unwrapped // Unwrap's answers, by href
}

type unwrapped struct {
	target, host string
	ok           bool
}

// Unwrap is the package's Unwrap, worked out once per href. Every link rule
// asks it about every link, and a huge link takes seconds to decode. Not safe
// for concurrent use, as rules run one at a time.
func (m *Message) Unwrap(href string) (target, host string, ok bool) {
	if u, seen := m.unwrapped[href]; seen {
		return u.target, u.host, u.ok
	}
	target, host, ok = Unwrap(href)
	if m.unwrapped == nil {
		m.unwrapped = make(map[string]unwrapped)
	}
	m.unwrapped[href] = unwrapped{target, host, ok}
	return target, host, ok
}

// Address is one parsed mailbox from From, Reply-To or Return-Path.
type Address struct {
	Name             string // display name with each encoded-word decoded on its own, as Thunderbird shows it; a word that can't be decoded stays as written; empty if none
	StdName          string // the name as net/mail decodes it; differs only if the encoding is malformed
	CutName          string // Name with base64 that lost its padding cut to whole groups, as Thunderbird shows it; "" when it is Name
	WrittenName      string // the name as a lenient client shows it: from the header as written when net/mail left an encoded-word, and Q with raw bytes past ASCII decoded; "" when it is Name
	Address          string // local@domain; empty if the header failed to parse
	Domain           string // lowercased part after the last '@'; the DNS rules look this up
	RegisteredDomain string // eTLD+1 of Domain; empty means unknown, so never treat two empties as a match
	Raw              string // header value as received, kept as evidence
}

// ReceivedHop is one Received header, split into fields but not validated.
type ReceivedHop struct {
	Index int    // 0 = most recent hop
	From  string // host after "from"
	By    string // host after "by"
	With  string // protocol after "with"
	IP    string // bracketed IP, if present
	Date  string // text after the last ';'
	Raw   string // full header value, kept for the report
}

// Attachment is the metadata kept for one attachment, inline or other non-body part.
type Attachment struct {
	Filename    string // as sent, decoded; may hold a path like ..\x.exe, so rules call filepath.Base
	ContentType string // declared type without parameters, e.g. application/pdf
	Size        int64  // bytes after transfer decoding
	SHA256      string // hex; what an analyst searches VirusTotal or the EDR for
	Magic       []byte // first 8 bytes only, for Day 4's content-mismatch rule
}

// Link is one URL found in the email. Nothing is fetched or resolved.
type Link struct {
	Href     string // as written in the email, entities decoded, spaces trimmed; kept for evidence
	Text     string // visible text of an <a>, whitespace collapsed; empty for other sources
	Joined   string // Text with no gap at a block tag where the text plainly runs on (see readings), which CSS can draw inline; "" when it is Text
	Glued    string // Text with no gap at any block tag, as main read it; "" when it is Text or Joined
	Touching string // Glued with no whitespace at a block's edge either, as cells draw it; "" when it is Text, Joined or Glued
	Apart    string // a line for each word Joined pulled lone words into: that word, then the word from after each, longest first ("Visit</div><div>paypal.c</div><div>om": Visitpaypal.com paypal.com); at most 20 words; "" when it pulled none
	Host     string // lowercased hostname, no port, brackets or trailing dot; empty for mailto:, cid:, relative or unparseable
	Source   string // where it came from: one of the Source constants
}

// Where a Link was found. Rules filter on this, e.g. LINK_TEXT_MISMATCH
// only looks at anchors.
const (
	SourceHTMLAnchor = "html-anchor" // <a href>
	SourceHTMLArea   = "html-area"   // <area href>
	SourceHTMLForm   = "html-form"   // <form action>
	SourceHTMLImg    = "html-img"    // <img src>
	SourceHTMLIframe = "html-iframe" // <iframe src>
	SourceText       = "text"        // bare URL in a text body, or in HTML text outside any <a>
)

// stringFields returns a pointer to every string in m, including nested
// structs and slice elements. Parse runs strings.ToValidUTF8 over all of them,
// so this list is the single place that guarantees valid UTF-8 for the report.
// TestStringFieldsCoversEveryString fails if a string field is added to
// Message (or a nested struct) without being listed here.
func (m *Message) stringFields() []*string {
	ps := []*string{&m.Subject, &m.RawSHA256}
	if m.From != nil {
		ps = append(ps, m.From.stringFields()...)
	}
	if m.ReturnPath != nil {
		ps = append(ps, m.ReturnPath.stringFields()...)
	}
	for _, a := range m.ReplyTo {
		if a != nil { // the slice holds pointers, so a nil entry is possible
			ps = append(ps, a.stringFields()...)
		}
	}
	// Index with i rather than "for _, h := range": h would be a copy, and
	// &h.Raw would point at the copy, not the hop stored in m.
	for i := range m.Received {
		ps = append(ps, m.Received[i].stringFields()...)
	}
	for i := range m.AuthResults {
		ps = append(ps, m.AuthResults[i].stringFields()...)
	}
	for i := range m.Attachments {
		ps = append(ps, m.Attachments[i].stringFields()...)
	}
	for i := range m.TextParts {
		ps = append(ps, &m.TextParts[i])
	}
	for i := range m.HTMLParts {
		ps = append(ps, &m.HTMLParts[i])
	}
	for i := range m.Links {
		ps = append(ps, m.Links[i].stringFields()...)
	}
	for i := range m.ParseErrors {
		ps = append(ps, &m.ParseErrors[i])
	}
	return ps
}

func (a *Address) stringFields() []*string {
	return []*string{&a.Name, &a.StdName, &a.CutName, &a.WrittenName, &a.Address, &a.Domain, &a.RegisteredDomain, &a.Raw}
}

// Index is an int, so it is not listed.
func (h *ReceivedHop) stringFields() []*string {
	return []*string{&h.From, &h.By, &h.With, &h.IP, &h.Date, &h.Raw}
}

// Size is an int64 and Magic is []byte (proto bytes, not a string), so
// neither is listed.
func (at *Attachment) stringFields() []*string {
	return []*string{&at.Filename, &at.ContentType, &at.SHA256}
}

// Source is always one of our constants, but the coverage test counts every
// string field, and cleaning it costs nothing.
func (l *Link) stringFields() []*string {
	return []*string{&l.Href, &l.Text, &l.Joined, &l.Glued, &l.Touching, &l.Apart, &l.Host, &l.Source}
}
