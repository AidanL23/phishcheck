package rules

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"
	"golang.org/x/text/unicode/norm"

	pb "github.com/AidanL23/phishcheck/gen/go/phishcheck/v1"
	"github.com/AidanL23/phishcheck/internal/email"
)

// senderDomainUnrelated fires when nothing in the mail has to do with the
// domain it is from (#70): a "Ledger" notice from jtidrive.com that never says
// JTI Drive. It needs no brand list and no trusted server, so it catches brands
// brands.go doesn't have, sent from a domain that passes every check. Honest
// mail names its sender somewhere: in the sender name, the subject, the text
// or a link.
type senderDomainUnrelated struct{}

func (senderDomainUnrelated) ID() string { return "SENDER_DOMAIN_UNRELATED" }

func (r senderDomainUnrelated) Check(_ context.Context, m *email.Message) []Finding {
	if m.From == nil || m.From.RegisteredDomain == "" || mailboxProvider(m.From.RegisteredDomain) {
		return nil
	}
	label, _, _ := strings.Cut(idnHost(m.From.RegisteredDomain).unicode, ".")
	if len(plainLetters(label, false)) < 3 {
		return nil // too short to look for, or in another alphabet
	}
	shown := shortened(m.From.Name) // a name can be megabytes
	name := [2]senderName{readName(shown, false), readName(shown, true)}
	if name[0].whole == "" && strings.ContainsFunc(shown, unicode.IsLetter) {
		return nil // in another alphabet, so it can't be compared with the domain
	}
	local, _, _ := strings.Cut(m.From.Address, "@")
	local, _, _ = strings.Cut(local, "+")
	branded := len(brandsInName(shown)) > 0 || len(brandsByWord(m, nameWords(shown))) > 0 // "Ledger Live" is no person
	oneWord := false                                                                      // the address has one word of the name
	for _, n := range name {
		if n.fits(label) || !branded && n.isPerson(local) {
			return nil
		}
		oneWord = oneWord || !branded && slices.ContainsFunc(n.parts, func(p string) bool {
			return len(p) >= 3 && !roleWords[p] && strings.Contains(plainLetters(local, false), p)
		})
	}

	names := mentionOf(label)
	web, fitting := 0, 0 // links to click, and those to the site of the sender's name
	designed, anchors := false, 0
	for _, l := range m.Links {
		// Also an attached image (cid:), which has no host.
		designed = designed || l.Source != email.SourceHTMLAnchor && l.Source != email.SourceText
		d := destinationOf(m, l)
		host := idnHost(d.host).unicode
		if host == "" {
			continue
		}
		if names(host) || names(pathOf(d.href)) {
			return nil
		}
		if l.Source == email.SourceHTMLImg {
			continue
		}
		web++
		if l.Source == email.SourceHTMLAnchor {
			anchors++
		}
		if rd, err := email.RegisteredDomain(host); err == nil {
			site, _, _ := strings.Cut(rd, ".")
			if name[0].is(site) || name[1].is(site) {
				fitting++
			}
		}
	}
	if web == 0 {
		return nil // with nothing to click, a personal note is as likely
	}
	if names(m.Subject) || slices.ContainsFunc(m.TextParts, names) ||
		slices.ContainsFunc(m.HTMLParts, func(body string) bool { return names(shownText(body)) }) {
		return nil
	}
	f := Finding{
		RuleID:      r.ID(),
		Severity:    pb.Severity_SEVERITY_HIGH,
		Description: "The sender's domain has nothing to do with the mail: not the sender's name, the subject, the text or any link",
		Evidence:    fmt.Sprintf("%q is not mentioned; From: %s", clipAddress(m.From.RegisteredDomain), fromEvidence(m.From.Name, m.From.Address)),
	}
	// Milder for a plain note, a mailbox such as bob@ from Bob Lee, or links
	// only to the site of the sender's name: a small shop whose mail comes from
	// another domain. One such link among others proves nothing, as phishing
	// copies a brand's whole footer. All the honest mail this fired on while
	// tuning, but one, was of these kinds. Milder also between colleagues, who
	// rarely name their own company.
	if internalMail(m) || fitting == web || oneWord || !designed && anchors < 3 {
		f.Severity = pb.Severity_SEVERITY_LOW
	}
	return []Finding{f}
}

// mentionOf returns a function that reports whether a text names label, the
// main part of a domain, in either spelling of an umlaut. A label under five
// letters must be a word of its own: "ace" is in "place". A longer one counts
// also across spaces, so "Example Shop" is found for example-shop.de.
func mentionOf(label string) func(string) bool {
	plain, spelled := plainLetters(label, false), plainLetters(label, true)
	var words []string // of a short label: "e-on" is also written "E.ON"
	for w := range strings.SplitSeq(label, "-") {
		words = append(words, plainLetters(w, false))
	}
	return func(text string) bool {
		for _, spell := range []bool{false, true} {
			if spell && isASCII(text) {
				break // reads the same
			}
			if len(plain) < 5 {
				next := 0 // the word of label expected now
				for w := range strings.FieldsFuncSeq(text, notInWord) {
					p := plainLetters(w, spell)
					if p != words[next] {
						next = 0
					}
					if p == words[next] {
						next++
					}
					if p == plain || p == spelled || next == len(words) {
						return true
					}
				}
				continue
			}
			if p := plainLetters(text, spell); strings.Contains(p, plain) || strings.Contains(p, spelled) {
				return true
			}
		}
		return false
	}
}

// pathOf returns the path of a URL, without its host or query: a sender's page
// on another site has its name there, as in facebook.com/jtidrive.
func pathOf(href string) string {
	_, rest, _ := strings.Cut(href, "//") // not "://", which "//example.net/x" lacks
	_, path, _ := strings.Cut(rest, "/")
	if end := strings.IndexAny(path, "?#"); end >= 0 {
		path = path[:end]
	}
	if plain, err := url.PathUnescape(path); err == nil {
		return plain
	}
	return path
}

func notInWord(r rune) bool {
	return !unicode.IsLetter(r) && !unicode.IsDigit(r) && !unicode.Is(unicode.Mn, r)
}

// shownText returns the words a reader of an HTML body can see, also as an
// image's alt text or an address to write to. Comments, styles and other markup
// are left out: a word hidden there ties the sender to nothing.
func shownText(body string) string {
	var b strings.Builder
	z := html.NewTokenizer(strings.NewReader(body))
	skip := false // inside <script> or <style>
	for {
		switch z.Next() {
		case html.ErrorToken: // end of input
			return b.String()
		case html.TextToken:
			if !skip {
				b.Write(z.Text())
				b.WriteByte('\n') // not a space, which can be inside a number
			}
		case html.EndTagToken:
			skip = false
		case html.StartTagToken, html.SelfClosingTagToken:
			tag, more := z.TagName()
			a := atom.Lookup(tag)
			skip = a == atom.Script || a == atom.Style
			for more {
				var key, value []byte
				key, value, more = z.TagAttr()
				if string(key) == "alt" || string(key) == "href" && len(value) > 7 && strings.EqualFold(string(value[:7]), "mailto:") {
					b.Write(value)
					b.WriteByte(' ')
				}
			}
		}
	}
}

// spelledOut are letters that Unicode doesn't split into a letter and an
// accent, as names without them are written: "Straße" is "strasse". The second
// is the longer spelling used in domains, where it differs.
var spelledOut = map[rune][2]string{
	'ß': {"ss", "ss"}, 'æ': {"ae", "ae"}, 'œ': {"oe", "oe"}, 'ø': {"o", "oe"}, 'ł': {"l", "l"}, 'đ': {"d", "d"}, 'ı': {"i", "i"},
}

// plainLetters returns the letters a-z and digits in s, lowercased and without
// accents: "Café-Zoë" is "cafezoe". With spell, umlauts are spelled out as in
// many domains: "Müller" is "mueller".
func plainLetters(s string, spell bool) string {
	column := 0
	if spell {
		column = 1
	}
	var b strings.Builder
	last := rune(0) // the letter an accent of its own (U+0308) belongs to
	for _, r := range s {
		switch {
		case r < rune(len(commonLetters)):
			b.WriteString(commonLetters[r][column])
		case unicode.Is(unicode.Mn, r):
			if spell {
				b.WriteString(umlautLetter(last, r))
			}
			continue // keep last, for a second accent
		case unicode.In(r, unicode.Latin, unicode.Common) && unicode.IsLetter(r):
			b.WriteString(plainLetter(r, spell))
		}
		last = r
	}
	return b.String()
}

// commonLetters is plainLetter for every character up to the end of Latin
// Extended-B, without and with spell. A mail can hold millions of them.
var commonLetters = func() (out [0x250][2]string) {
	for r := range out {
		out[r] = [2]string{plainLetter(rune(r), false), plainLetter(rune(r), true)}
	}
	return out
}()

// plainLetter is plainLetters for one character.
func plainLetter(r rune, spell bool) string {
	if long, ok := spelledOut[unicode.ToLower(r)]; ok {
		if spell {
			return long[1]
		}
		return long[0]
	}
	if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
		return "" // also "½" and "™", which NFKD spells with digits and letters
	}
	out, last := "", rune(0)
	for _, p := range strings.ToLower(norm.NFKD.String(string(r))) {
		switch {
		case p >= 'a' && p <= 'z' || p >= '0' && p <= '9':
			out += string(p)
			last = p
		case spell:
			out += umlautLetter(last, p)
		}
	}
	return out
}

// umlautLetter is the letter that accent adds to base in the longer spelling:
// the e of "ue" for "ü", the second a of "aa" for "å", else "".
func umlautLetter(base, accent rune) string {
	switch {
	case accent == '\u0308' && strings.ContainsRune("aouAOU", base):
		return "e"
	case accent == '\u030a' && (base == 'a' || base == 'A'):
		return "a"
	}
	return ""
}

// senderName is a sender's name as plainLetters: whole, without the words that
// say only what the sender does, word by word, and each word's first letter.
type senderName struct {
	whole, core, initials string
	parts                 []string
}

func readName(name string, spell bool) senderName {
	var n senderName
	var whole, core, initials strings.Builder
	for w := range strings.FieldsFuncSeq(name, notInWord) {
		p := plainLetters(w, spell)
		if p == "" {
			continue
		}
		n.parts = append(n.parts, p)
		whole.WriteString(p)
		initials.WriteByte(p[0])
		if !roleWords[p] {
			core.WriteString(p)
		}
	}
	n.whole, n.core, n.initials = whole.String(), core.String(), initials.String()
	return n
}

// roleWords say what a sender does, not who it is, so they tie no name to a
// domain and no address to a person.
var roleWords = map[string]bool{
	"support": true, "team": true, "service": true, "services": true, "customer": true, "info": true, "news": true,
	"newsletter": true, "account": true, "accounts": true, "security": true, "update": true, "online": true,
	"mail": true, "email": true, "center": true, "centre": true, "alert": true, "alerts": true, "official": true,
	"kundenservice": true, "notification": true, "notifications": true, "contact": true, "help": true,
	"helpdesk": true, "admin": true, "billing": true, "invoice": true, "invoices": true, "payment": true,
	"payments": true, "order": true, "orders": true, "sales": true, "department": true, "dept": true, "office": true,
	"bank": true, "wallet": true, "delivery": true, "rewards": true, "refund": true, "tax": true, "payroll": true, "from": true, "your": true, "the": true, "and": true,
	"for": true, "noreply": true, "reply": true,
}

// is reports whether a domain's main label is the name itself. A label that
// only has the name in it (ledger-verify) may be anyone's.
func (n senderName) is(label string) bool {
	site, spelled := plainLetters(label, false), plainLetters(label, true)
	return site != "" && (site == n.whole || site == n.core || spelled == n.whole || spelled == n.core)
}

// fits reports whether the name and a domain's main label could belong
// together: one holds the other, they share a word of four letters or more, or
// the label has the name's initials (rbcc, Rolling Bay Cycling Club).
func (n senderName) fits(label string) bool {
	if n.is(label) {
		return true
	}
	if n.core == "" {
		return false // "Security" fits no account-security-check.com
	}
	for _, spell := range []bool{false, true} {
		site := plainLetters(label, spell)
		if len(site) >= 3 && strings.Contains(n.whole, site) || len(n.core) >= 3 && strings.Contains(site, n.core) {
			return true
		}
		for p := range strings.SplitSeq(label, "-") {
			if p = plainLetters(p, spell); len(p) >= 4 && !roleWords[p] && strings.Contains(n.whole, p) {
				return true
			}
		}
		for _, p := range n.parts {
			if !roleWords[p] && (len(p) >= 4 && strings.Contains(site, p) || len(p) == 3 && strings.HasPrefix(site, p)) {
				return true
			}
		}
		if len(n.initials) >= 2 && n.initials == site || len(n.initials) >= 3 && strings.Contains(site, n.initials) {
			return true
		}
	}
	return false
}

// isPerson reports whether local, the part of an address before the "@", is
// built from the full name of a person, as bob.lee@, blee@ and bobl@ are from
// Bob Lee: people write from an employer's domain without saying so. A name
// with a role in it is no person's.
func (n senderName) isPerson(local string) bool {
	if len(n.parts) < 2 || slices.ContainsFunc(n.parts, func(p string) bool { return roleWords[p] }) {
		return false
	}
	local = plainLetters(local, false)
	first, last := n.parts[0], n.parts[len(n.parts)-1]
	return len(first) >= 2 && len(last) >= 2 && (strings.Contains(local, first) && strings.Contains(local, last) ||
		strings.Contains(local, first[:1]+last) || len(first) >= 3 && strings.Contains(local, first+last[:1]))
}

// mailboxProvider reports whether anyone can get a mailbox on rd, a registered
// domain, so that it says nothing about the sender.
func mailboxProvider(rd string) bool {
	return mailboxProviders[rd] || countryMailboxes.MatchString(rd)
}

// countryMailboxes are the big free mailboxes, which have a domain in most
// countries: yahoo.ca, aol.co.uk, live.com.au.
var countryMailboxes = regexp.MustCompile(`^(?:yahoo|hotmail|live|outlook|aol|gmx|yandex|protonmail)\.(?:com|[a-z]{2}|co\.[a-z]{2}|com\.[a-z]{2})$`)

// mailboxProviders are other free mail and internet providers.
var mailboxProviders = func() map[string]bool {
	out := map[string]bool{}
	for d := range strings.FieldsSeq(`
		gmail.com googlemail.com msn.com ymail.com icloud.com me.com mac.com gmx.net web.de mail.com proton.me pm.me zoho.com
		fastmail.com hey.com tutanota.com tuta.io hushmail.com duck.com mail.ru bk.ru list.ru inbox.ru rambler.ru ukr.net qq.com 163.com
		126.com sina.com foxmail.com naver.com daum.net nate.com rediffmail.com comcast.net verizon.net att.net
		sbcglobal.net cox.net charter.net bellsouth.net earthlink.net btinternet.com sky.com virginmedia.com
		ntlworld.com talktalk.net shaw.ca rogers.com sympatico.ca telus.net bigpond.com optusnet.com.au xtra.co.nz
		orange.fr wanadoo.fr laposte.net free.fr sfr.fr bbox.fr neuf.fr t-online.de freenet.de arcor.de vodafone.de
		telenet.be skynet.be kpnmail.nl planet.nl xs4all.nl home.nl hetnet.nl ziggo.nl bluewin.ch libero.it alice.it
		tin.it virgilio.it tiscali.it telefonica.net wp.pl o2.pl onet.pl interia.pl seznam.cz centrum.cz abv.bg
		nifty.com biglobe.ne.jp ocn.ne.jp so-net.ne.jp docomo.ne.jp ezweb.ne.jp softbank.ne.jp uol.com.br bol.com.br
		terra.com.br ig.com.br globo.com rocketmail.com`) {
		out[d] = true
	}
	return out
}()
