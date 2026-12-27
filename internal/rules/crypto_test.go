package rules

import (
	"testing"

	pb "github.com/AidanL23/phishcheck/gen/go/phishcheck/v1"
)

// TestCryptoLure: talk of the reader's crypto counts only from a sender whose
// name fits neither its domain nor its address.
func TestCryptoLure(t *testing.T) {
	const none = pb.Severity_SEVERITY_UNSPECIFIED // no finding
	const link = ` <a href="https://evil.example.net/">Open</a>`
	const lure = "Verify your wallet to claim the airdrop." + link
	for _, tt := range []struct {
		name, headers, body string
		want                pb.Severity
	}{
		{"through someone else's platform", "From: SUSHI SWAP <news@kickserv.com>", lure, high},
		{"only in the subject", "From: Leap Wallet <info@concret0.com>\r\nSubject: Your recovery phrase", "Hello" + link, high},
		{"only a role as the name", "From: Support <support@befiling.example.org>", lure, high},
		{"no name", "From: info@concret0.com", lure, high},
		{"from a free mailbox", "From: Tether <x1970@gmail.com>", "Claim your USDT" + link, high},
		{"from a free mailbox with a short domain", "From: Tether <x1970@qq.com>", "Claim your USDT" + link, high},
		{"with an attachment and no link", "From: Tether <x1970@gmail.com>\r\nMIME-Version: 1.0\r\nContent-Disposition: attachment; filename=a.html\r\nSubject: Claim your USDT", "hi", high},
		{"a brand in the address", "From: Ledger <ledger@jtidrive.com>", "Connect your Ledger device" + link, high},
		{"a brand with a first name in the address", "From: Katie from Ledger <katie@events.example.net>", "Update your Ledger device" + link, high},
		{"a brand's name in someone else's domain", "From: Coinbase <a@coinbase-support.com>", lure, high},
		{"a brand's name under a cheap suffix", "From: Coinbase <a@coinbase.xyz>", lure, high},
		{"a brand's name under a country suffix anyone uses", "From: Coinbase <a@coinbase.io>", lure, high},
		{"a brand's name under a cheap country suffix", "From: Coinbase <a@coinbase.pw>", lure, high},
		{"a brand's name under a cheap second-level suffix", "From: Coinbase <a@coinbase.com.co>", lure, high},
		{"an everyday brand word alone, in someone else's domain", "From: Ledger <a@ledger-verify.com>", "Check your recovery phrase" + link, high},
		{"the same, in a mail that doesn't say the brand's words", "From: Ledger <a@ledger.xyz>", lure, high},
		{"crypto words posing as a person", "From: Airdrop Claim <airdrop.claim@gmail.com>", lure, high},
		{"a two-letter domain", "From: Tether <a@x1.com>", lure, high},
		{"a name in lookalike letters", "From: =?utf-8?B?0J7QmtCl?= <a@evilhost.com>", lure, high}, // OKX, all Cyrillic
		{"a number in the name and the address", "From: Airdrop 2026 <promo2026@evilhost.com>", lure, high},
		{"a crypto word in the name and the address", "From: Airdrop Center <airdrop@evilhost.com>", lure, high},
		{"with hidden characters", "From: SUSHI SWAP <news@kickserv.com>", "Claim your air\u200bdrop" + link, high},
		{"with lookalike letters", "From: SUSHI SWAP <news@kickserv.com>", "Claim your \u0430irdrop" + link, high},

		// With nothing to open it may be a note from a person.
		{"a relative's note", "From: Mum <jane52@gmail.com>", "Did you sell your bitcoin? I could not verify your wallet.", low},

		{"an exchange", "From: Harbourcoin <no-reply@mail.harbourcoin.com>", lure, none},
		{"an exchange with no name", "From: no-reply@mail.harbourcoin.com", lure + " Harbourcoin Ltd", none},
		{"an exchange with only a role", "From: Support <support@harbourcoin.com>", lure + " Harbourcoin Ltd", none},
		{"a listed exchange with no name", "From: no-reply@coinbase.com", lure, none},
		{"a wallet maker's shop", "From: Iron Acorn Store <orders@ironacorn.io>", "Update: your hardware wallet has shipped" + link, none},
		{"a newsletter", "From: TLDR InfoSec <dan@tldrnewsletter.com>", lure, none},
		{"a listed brand", "From: PayPal <service@paypal.com>", lure, none},
		{"a listed brand's country site", "From: PayPal <service@paypal.co.uk>", lure, none},
		{"a newsletter on a platform, in the address", "From: Bankless <bankless@substack.com>", lure, none},
		{"a newsletter with a brand's word in its name", "From: Ledger Insights <news@ledgerinsights.com>", "Update: our review of each hardware wallet" + link, none},
		{"a person with a brand's word as a surname", "From: Bob Ripple <bob.ripple@acme.com>", "Did you claim your XRP?" + link, none},
		{"a company with a short domain", "From: HP <news@hp.com>", lure, none},
		{"a domain in another alphabet", "From: Tether <a@\u043f\u0440\u0438\u043c\u0435\u0440.com>", lure, none},
		{"a friend", "From: Gaz Tillotson <gaz.tillotson@gmail.com>", lure, none},
		{"a colleague", "From: Bob Lee <blee@acme.com>", lure, none},
		{"a colleague's first name", "From: Bob Lee <bob@acme.com>", lure, none},
		{"no crypto", "From: SUSHI SWAP <news@kickserv.com>", "Claim our menu for this week" + link, none},
		{"news about crypto", "From: Morning Brief <news@kickserv.com>", "BTC fell 3% today and a blockchain start-up closed." + link, none},
		{"Apple's AirDrop", "From: Mum <jane52@gmail.com>", "I sent the photos by AirDrop." + link, none},
		{"a developer's tokens", "From: Dev Portal <no-reply@kickserv.com>", "Your tokens have expired, verify your email" + link, none},
		{"a notification in a person's name", "From: Jane Doe <notifications@github.com>", "Re: [acme/app] Add USDC support" + link, none},
		{"a ticker inside a link", "From: Morning Brief <news@kickserv.com>", "Verify: https://click.kickserv.com/ls/aQ4btc7Zx-9", none},
		{"a boarding pass", "From: Your trip <no-reply@bookings.example.net>", "Add it to your wallet, or any digital wallet." + link, none},
		{"an address with no domain", "From: Wallet <x@promo7017>", lure, none}, // other rules' problem
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := severityOf(t, cryptoLure{}, tt.headers, tt.body); got != tt.want {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
}
