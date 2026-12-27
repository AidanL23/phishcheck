package rules

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"golang.org/x/net/publicsuffix"

	pb "github.com/AidanL23/phishcheck/gen/go/phishcheck/v1"
	"github.com/AidanL23/phishcheck/internal/email"
)

// cryptoLure fires on mail that wants something done with the reader's crypto,
// from a sender whose name has nothing to do with the address: "SUSHI SWAP"
// from kickserv.com offering an airdrop (#87). Such lures often go through
// someone else's platform, whose footer names its own domain, so
// SENDER_DOMAIN_UNRELATED stays quiet. An exchange or a newsletter has a name
// that fits its domain, and a friend or a colleague has theirs in the address.
// HIGH: alone it reaches SUSPICIOUS. LOW with nothing to open, as a note from
// a relative can be.
type cryptoLure struct{}

func (cryptoLure) ID() string { return "CRYPTO_LURE" }

// walletPhrases are enough alone. The others are ordinary in news, shops and
// work mail (and AirDrop is also Apple's), so each needs one of askPhrases near.
var (
	walletPhrases = newPhrases(`
		recovery phrase
		seed phrase
		verify your wallet
		validate your wallet
		connect your wallet
		update your wallet
		upgrade your wallet
		restore your wallet
		secure your wallet
		wallet verification
		wallet migration`)
	cryptoPhrases = newPhrases(`
		airdrop
		airdrops
		usdt
		usdc
		xrp
		btc
		your bitcoin
		your bitcoins
		your crypto
		your cryptocurrency
		your eth
		bitcoin core
		metamask
		ledger live
		ledger nano
		ledger wallet
		ledger device
		ledger stax
		ledger flex
		hardware wallet
		crypto wallet
		software wallet
		cold wallet
		desktop wallet
		trust wallet
		token claim
		token sale
		token launch
		token migration`)
	askPhrases = newPhrases(`
		claim
		claiming
		eligible
		eligibility
		receive
		received
		withdraw
		withdrawal
		deposit
		balance
		transfer
		transaction
		reward
		rewards
		bonus
		giveaway
		verify
		verification
		validate
		confirm
		connect
		secure
		update
		upgrade
		firmware
		install
		download`)
)

// webAddress matches a URL, which isn't read: a random token in one can hold
// any short word, as "btc" is in "aQ4btc7Zx".
var webAddress = regexp.MustCompile(`https?://\S+`)

func (r cryptoLure) Check(_ context.Context, m *email.Message) []Finding {
	if m.From == nil || m.From.RegisteredDomain == "" {
		return nil
	}
	texts := wordsIn(m, func(body string) string { return webAddress.ReplaceAllString(body, " ") })
	if nameFitsSender(m, texts) {
		return nil
	}
	for _, said := range texts {
		found := ""
		if topic, ask := near(said, cryptoPhrases, askPhrases); topic != "" {
			found = fmt.Sprintf("%q near %q", topic, ask)
		}
		for i, word := range wordsOf(said) {
			if p := walletPhrases.at(said[i:], word); p != "" {
				found = fmt.Sprintf("%q", p)
				break
			}
		}
		if found == "" {
			continue
		}
		f := Finding{
			RuleID:      r.ID(),
			Severity:    pb.Severity_SEVERITY_HIGH,
			Description: "The text wants something done with the reader's crypto, but the sender's name fits neither its domain nor its address",
			Evidence:    fmt.Sprintf("%s; From: %s", found, fromEvidence(m.From.Name, m.From.Address)),
		}
		if len(m.Attachments) == 0 && !slices.ContainsFunc(m.Links, func(l email.Link) bool { return l.Host != "" && l.Source != email.SourceHTMLImg }) {
			f.Severity = pb.Severity_SEVERITY_LOW
		}
		return []Finding{f}
	}
	return nil
}

// nameFitsSender reports whether the sender's name belongs with its address: a
// listed brand on its own domain or a country site, else a name that fits the
// domain or has a word in the part before the "@". A sender with no name, or
// only a role such as "Support", fits if texts, from wordsIn, name its
// domain. It is also true if the two can't be compared, being in different
// alphabets.
func nameFitsSender(m *email.Message, texts []string) bool {
	rd := m.From.RegisteredDomain
	if ownedByAnyBrand(rd) {
		return true // such as Coinbase's own mail with no name
	}
	shown := shortened(m.From.Name)
	words := nameWords(shown) + disguisedWords(shown)
	if named := brandsIn(words); len(named) > 0 {
		return slices.ContainsFunc(named, func(b Brand) bool { return countrySite(rd, b) })
	}
	everyday := len(brandsByWord(m, words)) > 0 // "Ledger", which is no person's name

	label, _, _ := strings.Cut(idnHost(rd).unicode, ".")
	local, _, _ := strings.Cut(m.From.Address, "@")
	local = plainLetters(local, false)
	read := foldDomain(noHidden(shown)) // a name all in lookalike letters too
	name := [2]senderName{readName(read, false), readName(read, true)}
	if name[0].whole == "" && strings.ContainsFunc(shown, unicode.IsLetter) {
		return true
	}
	// Alone, or with a role, such a word is the brand, whatever else the mail
	// says. In "Ledger Insights" it may not be.
	for _, b := range brands {
		if b.Word != "" && b.Word == name[0].core {
			return countrySite(rd, b)
		}
	}
	company := !mailboxProvider(rd)
	if company && plainLetters(label, false) == "" {
		return true
	}
	if name[0].core == "" {
		return company && slices.ContainsFunc(texts, mentionOf(label))
	}
	person := !slices.ContainsFunc(name[0].parts, func(p string) bool { return lureWords[p] })
	for _, n := range name {
		if company && n.fits(label) || person && n.isPerson(local) || !everyday && slices.ContainsFunc(n.parts, func(p string) bool {
			return len(p) >= 3 && !roleWords[p] && !lureWords[p] && strings.ContainsFunc(p, unicode.IsLetter) && strings.Contains(local, p)
		}) {
			return true
		}
	}
	return false
}

// lureWords tie no name to an address: anyone can get airdrop@.
var lureWords = map[string]bool{
	"airdrop": true, "crypto": true, "bitcoin": true, "btc": true, "eth": true, "token": true, "tokens": true, "claim": true, "coin": true,
}

// countrySite reports whether rd is b's name under the suffix of a country
// where many brands have a site, such as paypal.co.uk, which isn't listed but
// is most likely the brand's. Others, such as .io and .pw, are cheap or open
// to anyone.
func countrySite(rd string, b Brand) bool {
	suffix, _ := publicsuffix.PublicSuffix(rd)
	return countrySuffixes[suffix] && domainName(rd) == strings.TrimSuffix(b.Name, ".com")
}

var countrySuffixes = func() map[string]bool {
	out := map[string]bool{}
	for s := range strings.FieldsSeq(`
		at be ca ch cz de dk es fi fr gr hu ie it nl no pl pt ro se sk co.uk
		com.ar com.au com.br com.mx com.sg com.tr co.in co.jp co.kr co.nz co.za in jp`) {
		out[s] = true
	}
	return out
}()
