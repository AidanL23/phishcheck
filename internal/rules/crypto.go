package rules

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"unicode"

	pb "github.com/AidanL23/phishcheck/gen/go/phishcheck/v1"
	"github.com/AidanL23/phishcheck/internal/email"
)

// cryptoLure fires on mail about the reader's crypto from a sender whose name
// has nothing to do with the address: "SUSHI SWAP" from kickserv.com offering
// an airdrop (#87). Such lures often go through someone else's platform, whose
// footer names its own domain, so SENDER_DOMAIN_UNRELATED stays quiet. An
// exchange or a newsletter has a name that fits its domain, and a friend or a
// colleague has theirs in the address. HIGH: alone it reaches SUSPICIOUS.
type cryptoLure struct{}

func (cryptoLure) ID() string { return "CRYPTO_LURE" }

// cryptoPhrases are about crypto the reader has or could get. News says
// "bitcoin" and "blockchain", and a boarding pass goes in "your wallet", so
// those aren't enough.
var cryptoPhrases = newPhrases(`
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
	your tokens
	claim bitcoin
	claim tokens
	metamask
	ledger live
	ledger nano
	ledger wallet
	ledger device
	ledger stax
	ledger flex
	recovery phrase
	seed phrase
	hardware wallet
	crypto wallet
	software wallet
	cold wallet
	desktop wallet
	verify your wallet
	validate your wallet
	connect your wallet
	update your wallet
	upgrade your wallet
	restore your wallet
	secure your wallet
	wallet update
	wallet verification
	wallet migration
	wallet connect
	token claim
	token sale
	token launch
	token migration`)

func (r cryptoLure) Check(_ context.Context, m *email.Message) []Finding {
	if m.From == nil || m.From.RegisteredDomain == "" || nameFitsSender(m) {
		return nil
	}
	for _, said := range mailWords(m) {
		for i, word := range wordsOf(said) {
			if p := cryptoPhrases.at(said[i:], word); p != "" {
				return []Finding{{
					RuleID:      r.ID(),
					Severity:    pb.Severity_SEVERITY_HIGH,
					Description: "The text is about the reader's crypto, but the sender's name fits neither its domain nor its address",
					Evidence:    fmt.Sprintf("%q; From: %s", p, fromEvidence(m.From.Name, m.From.Address)),
				}}
			}
		}
	}
	return nil
}

// nameFitsSender reports whether the sender's name belongs with its address: a
// listed brand on its own domain or a country site, else a name that fits the domain or has a
// word in the part before the "@". It is also true if the two can't be
// compared, being in different alphabets.
func nameFitsSender(m *email.Message) bool {
	shown := shortened(m.From.Name)
	words := nameWords(shown) + disguisedWords(shown)
	if named := append(brandsIn(words), brandsByWord(m, words)...); len(named) > 0 {
		// paypal.co.uk isn't listed, but is most likely PayPal's too.
		rd := m.From.RegisteredDomain
		return slices.ContainsFunc(named, func(b Brand) bool { return b.ownsDomain(rd) || domainName(rd) == b.Name })
	}
	label, _, _ := strings.Cut(idnHost(m.From.RegisteredDomain).unicode, ".")
	local, _, _ := strings.Cut(m.From.Address, "@")
	local = plainLetters(local, false)
	name := [2]senderName{readName(shown, false), readName(shown, true)}
	if len(plainLetters(label, false)) < 3 || name[0].whole == "" && strings.ContainsFunc(shown, unicode.IsLetter) {
		return true
	}
	for _, n := range name {
		if !mailboxProvider(m.From.RegisteredDomain) && n.fits(label) || n.isPerson(local) ||
			slices.ContainsFunc(n.parts, func(p string) bool { return len(p) >= 3 && !roleWords[p] && strings.Contains(local, p) }) {
			return true
		}
	}
	return false
}
