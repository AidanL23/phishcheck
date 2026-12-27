package rules

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"unicode"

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
	if m.From == nil || m.From.RegisteredDomain == "" || mailboxProviders[m.From.RegisteredDomain] {
		return nil
	}
	label, _, _ := strings.Cut(idnHost(m.From.RegisteredDomain).unicode, ".")
	word := plainLetters(label)
	if len(word) < 3 {
		return nil // too short to look for, or in another alphabet
	}
	name := readName(shortened(m.From.Name)) // a name can be megabytes
	if name.whole == "" && strings.ContainsFunc(m.From.Name, unicode.IsLetter) {
		return nil // in another alphabet, so it can't be compared with the domain
	}
	if name.fits(label) || name.isPerson(m.From.Address) {
		return nil
	}

	web, linkFits, anchors, images := false, false, 0, 0
	for _, l := range m.Links {
		host := destinationOf(m, l).host
		if host == "" {
			continue
		}
		if strings.Contains(plainLetters(idnHost(host).unicode), word) {
			return nil
		}
		if l.Source == email.SourceHTMLImg {
			images++
			continue
		}
		web = true
		if l.Source == email.SourceHTMLAnchor {
			anchors++
		}
		if rd, err := email.RegisteredDomain(host); err == nil && !linkFits {
			site, _, _ := strings.Cut(rd, ".")
			linkFits = name.fits(site)
		}
	}
	if !web {
		return nil // with nothing to click, a personal note is as likely
	}
	mentions := func(text string) bool { return strings.Contains(plainLetters(text), word) }
	if mentions(m.Subject) || slices.ContainsFunc(m.TextParts, mentions) || slices.ContainsFunc(m.HTMLParts, mentions) {
		return nil
	}
	f := Finding{
		RuleID:      r.ID(),
		Severity:    pb.Severity_SEVERITY_HIGH,
		Description: "The sender's domain has nothing to do with the mail: not the sender's name, the subject, the text or any link",
		Evidence:    fmt.Sprintf("%q is not mentioned; From: %s", clipAddress(m.From.RegisteredDomain), fromEvidence(m.From.Name, m.From.Address)),
	}
	// Milder for a plain note, or when a link goes to a site that fits the
	// sender's name: a small shop whose mail comes from another domain. All
	// the honest mail this fired on while tuning, but one, was of these kinds.
	if linkFits || images == 0 && anchors < 3 {
		f.Severity = pb.Severity_SEVERITY_LOW
	}
	return []Finding{f}
}

// plainLetters returns the letters a-z and digits in s, lowercased and without
// accents: "Café-Zoë" is "cafezoe". Spaces go too, so "Example Shop" is found
// for example-shop.de.
func plainLetters(s string) string {
	var b strings.Builder
	add := func(r rune) {
		if r >= 'A' && r <= 'Z' {
			r += 'a' - 'A'
		}
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			b.WriteByte(byte(r))
		}
	}
	for _, r := range s {
		if r < unicode.MaxASCII {
			add(r)
		} else if unicode.In(r, unicode.Latin, unicode.Common) && unicode.IsLetter(r) {
			for _, p := range norm.NFKD.String(string(r)) {
				add(p)
			}
		}
	}
	return b.String()
}

// senderName is a sender's name as plainLetters: whole, word by word, and the
// first letter of each word.
type senderName struct {
	whole, initials string
	parts           []string
}

func readName(name string) senderName {
	n := senderName{whole: plainLetters(name)}
	var initials strings.Builder
	for w := range strings.FieldsFuncSeq(name, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) && !unicode.Is(unicode.Mn, r) }) {
		if p := plainLetters(w); p != "" {
			n.parts = append(n.parts, p)
			initials.WriteByte(p[0])
		}
	}
	n.initials = initials.String()
	return n
}

// roleWords say what a sender does, not who it is, so they tie no name to a
// domain and no address to a person.
var roleWords = map[string]bool{
	"support": true, "team": true, "service": true, "services": true, "customer": true, "info": true, "news": true,
	"newsletter": true, "account": true, "accounts": true, "security": true, "update": true, "online": true,
	"mail": true, "email": true, "center": true, "centre": true, "alert": true, "alerts": true, "official": true,
	"kundenservice": true, "notification": true, "notifications": true, "contact": true, "help": true,
	"helpdesk": true, "admin": true, "billing": true, "from": true, "your": true, "the": true, "and": true,
	"for": true, "noreply": true, "reply": true,
}

// fits reports whether the name and a domain's main label could belong
// together: one holds the other, they share a word of four letters or more, or
// the label has the name's initials (rbcc, Rolling Bay Cycling Club).
func (n senderName) fits(label string) bool {
	site := plainLetters(label)
	if len(site) >= 3 && strings.Contains(n.whole, site) || len(n.whole) >= 3 && strings.Contains(site, n.whole) {
		return true
	}
	for p := range strings.SplitSeq(label, "-") {
		if p = plainLetters(p); len(p) >= 4 && !roleWords[p] && strings.Contains(n.whole, p) {
			return true
		}
	}
	for _, p := range n.parts {
		if !roleWords[p] && (len(p) >= 4 && strings.Contains(site, p) || len(p) == 3 && strings.HasPrefix(site, p)) {
			return true
		}
	}
	return len(n.initials) >= 2 && n.initials == site || len(n.initials) >= 3 && strings.Contains(site, n.initials)
}

// isPerson reports whether address is built from the name of a person, as
// bob.lee@ and blee@ are from Bob Lee: people write from an employer's domain
// without saying so. One word is no person's full name, and neither is one with
// a role in it, or "Ledger Support" could write from ledger@.
func (n senderName) isPerson(address string) bool {
	if len(n.parts) < 2 || slices.ContainsFunc(n.parts, func(p string) bool { return roleWords[p] }) {
		return false
	}
	local, _, _ := strings.Cut(address, "@")
	local, _, _ = strings.Cut(local, "+")
	local = plainLetters(local)
	if slices.ContainsFunc(n.parts, func(p string) bool { return len(p) >= 3 && strings.Contains(local, p) }) {
		return true
	}
	short := n.parts[0][:1] + n.parts[len(n.parts)-1]
	return len(short) >= 3 && strings.Contains(local, short)
}

// mailboxProviders are domains anyone can get a mailbox on, so the domain says
// nothing about the sender: free mail and internet providers.
var mailboxProviders = func() map[string]bool {
	out := map[string]bool{}
	for d := range strings.FieldsSeq(`
		gmail.com googlemail.com outlook.com outlook.de outlook.fr outlook.es hotmail.com hotmail.co.uk hotmail.de
		hotmail.es hotmail.fr hotmail.it live.com live.co.uk live.fr live.nl msn.com yahoo.com yahoo.co.jp yahoo.co.uk
		yahoo.com.br yahoo.de yahoo.es yahoo.fr yahoo.it ymail.com aol.com icloud.com me.com mac.com gmx.at gmx.ch
		gmx.com gmx.de gmx.net gmx.us web.de mail.com proton.me protonmail.com pm.me zoho.com fastmail.com hey.com
		tutanota.com tuta.io hushmail.com duck.com yandex.com yandex.ru mail.ru bk.ru list.ru inbox.ru rambler.ru
		ukr.net qq.com 163.com 126.com sina.com foxmail.com naver.com daum.net nate.com rediffmail.com
		comcast.net verizon.net att.net sbcglobal.net cox.net charter.net bellsouth.net earthlink.net
		btinternet.com sky.com virginmedia.com ntlworld.com talktalk.net shaw.ca rogers.com sympatico.ca telus.net
		bigpond.com optusnet.com.au xtra.co.nz orange.fr wanadoo.fr laposte.net free.fr sfr.fr bbox.fr neuf.fr
		t-online.de freenet.de arcor.de vodafone.de telenet.be skynet.be kpnmail.nl planet.nl xs4all.nl home.nl
		hetnet.nl ziggo.nl bluewin.ch libero.it alice.it tin.it virgilio.it tiscali.it telefonica.net wp.pl o2.pl
		onet.pl interia.pl seznam.cz centrum.cz abv.bg nifty.com biglobe.ne.jp ocn.ne.jp so-net.ne.jp docomo.ne.jp
		ezweb.ne.jp softbank.ne.jp uol.com.br bol.com.br terra.com.br ig.com.br globo.com`) {
		out[d] = true
	}
	return out
}()
