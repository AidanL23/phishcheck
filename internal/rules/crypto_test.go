package rules

import (
	"testing"

	pb "github.com/AidanL23/phishcheck/gen/go/phishcheck/v1"
)

// TestCryptoLure: talk of the reader's crypto counts only from a sender whose
// name fits neither its domain nor its address.
func TestCryptoLure(t *testing.T) {
	const lure = "Verify your wallet to claim the airdrop."
	for _, tt := range []struct {
		name, headers, body string
		fires               bool
	}{
		{"through someone else's platform", "From: SUSHI SWAP <news@kickserv.com>", lure, true},
		{"only in the subject", "From: Leap Wallet <info@concret0.com>\r\nSubject: Your recovery phrase", "Hello", true},
		{"only a role as the name", "From: Support <support@zendesk.com>", lure, true},
		{"no name", "From: info@concret0.com", lure, true},
		{"from a free mailbox", "From: Tether <x1970@gmail.com>", "Claim your USDT", true},
		{"a brand in the address", "From: Ledger <ledger@jtidrive.com>", "Connect your Ledger device", true},
		{"a brand with a first name in the address", "From: Katie from Ledger <katie@events.example.net>", "Connect your Ledger device", true},
		{"a brand's name in someone else's domain", "From: Coinbase <a@coinbase-support.com>", lure, true},
		{"with hidden characters", "From: SUSHI SWAP <news@kickserv.com>", "Claim your air\u200bdrop", true},
		{"with lookalike letters", "From: SUSHI SWAP <news@kickserv.com>", "Claim your \u0430irdrop", true},

		{"an exchange", "From: Harbourcoin <no-reply@mail.harbourcoin.com>", lure, false},
		{"a wallet maker's shop", "From: Iron Acorn Store <orders@ironacorn.io>", "Your hardware wallet has shipped", false},
		{"a newsletter", "From: TLDR InfoSec <dan@tldrnewsletter.com>", lure, false},
		{"a listed brand", "From: PayPal <service@paypal.com>", lure, false},
		{"a listed brand's country site", "From: PayPal <service@paypal.co.uk>", lure, false},
		{"a newsletter on a platform, in the address", "From: Bankless <bankless@substack.com>", lure, false},
		{"a friend", "From: Gaz Tillotson <gaz.tillotson@gmail.com>", "Did you sell your bitcoin?", false},
		{"a colleague", "From: Bob Lee <blee@acme.com>", "Did you sell your bitcoin?", false},
		{"a colleague's first name", "From: Bob Lee <bob@acme.com>", "Did you sell your bitcoin?", false},
		{"no crypto", "From: SUSHI SWAP <news@kickserv.com>", "Our menu for this week", false},
		{"news about crypto", "From: Morning Brief <news@kickserv.com>", "Bitcoin fell 3% and a blockchain start-up closed.", false},
		{"a boarding pass", "From: Your trip <no-reply@bookings.example.net>", "Add it to your wallet, or any digital wallet.", false},
		{"an address with no domain", "From: Wallet <x@promo7017>", lure, false}, // other rules' problem
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := severityOf(t, cryptoLure{}, tt.headers, tt.body)
			if want := map[bool]pb.Severity{true: high}[tt.fires]; got != want {
				t.Errorf("got %v, want %v", got, want)
			}
		})
	}
}
