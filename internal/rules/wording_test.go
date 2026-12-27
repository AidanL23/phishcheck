package rules

import (
	"strings"
	"testing"
	"time"

	pb "github.com/AidanL23/phishcheck/gen/go/phishcheck/v1"
	"github.com/AidanL23/phishcheck/internal/email"
)

// TestEverydayBrandWords: "Ledger" and "Ripple" are ordinary words, so as a
// sender's name they count only when the mail is about the brand (#64, #71).
func TestEverydayBrandWords(t *testing.T) {
	const none = pb.Severity_SEVERITY_UNSPECIFIED // no finding
	for _, tt := range []struct {
		name, headers, body string
		want                pb.Severity
	}{
		{"named in the body", "From: Ledger <a@aerosimple.com>", "Open <b>Ledger</b> Live to update.", medium},
		{"in the subject", "From: Ledger <a@aerosimple.com>\r\nSubject: Your recovery phrase", "Hello", medium},
		{"among other words", "From: Katie from Ledger <a@aerosimple.com>", "Your Ledger device", medium},
		{"in lookalike letters", "From: =?utf-8?Q?L=D0=B5dger?= <a@aerosimple.com>", "Your Ledger device", medium},
		{"ripple", "From: Ripple <a@evil.net>", "Claim your XRP now", medium},

		{"ledger with a capital I", "From: =?utf-8?Q?=D3=80edger?= <a@evil.net>", "Open Ledger Live", medium},
		{"mcafee", "From: McAfee <a@evil.net>", "Your antivirus has expired", medium},
		{"mcafee support", "From: McAfee Support <a@evil.net>", "Hello", medium},
		{"a person called McAfee", "From: Sue McAfee <sue.mcafee@acme.com>", "Lunch? This email has been scanned for viruses. Your subscription to our news has expired.", none},

		{"an accounting app", "From: Ledger <a@acme-books.com>", "Your general ledger is ready. Two accounts don't balance.", none},
		{"an accounting team", "From: General Ledger <gl@acme.com>", "Please post your journal entries.", none},
		{"ledger's own domain", "From: Ledger <a@ledger.com>", "Open Ledger Live to update.", none},
		{"a yoga studio", "From: Ripple Yoga <hi@ripple-yoga.com>", "Classes this week", none},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := severityOf(t, displayNameBrandMismatch{}, tt.headers, tt.body); got != tt.want {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
}

// TestHonestNeighborOfBrand: finance.com is one letter from binance.com.
func TestHonestNeighborOfBrand(t *testing.T) {
	for host, want := range map[string]int{"www.finance.com": 0, "blnance.com": 1, "tipple.com": 0, "ripples.com": 0, "walmart.cn": 0} {
		m := &email.Message{Links: []email.Link{{Href: "https://" + host + "/", Host: host, Source: email.SourceHTMLAnchor}}}
		if got := check(urlLookalikeDomain{}, m); len(got) != want {
			t.Errorf("%s: got %+v, want %d findings", host, got, want)
		}
	}
	// Nor is every site with the word "ripple" in it Ripple's.
	for host, want := range map[string]int{"www.ripple-yoga.com": 0, "ripple.com.evil.net": 1, "ledger-verify.com": 1, "www.aok-bv.de": 0} {
		m := &email.Message{Links: []email.Link{{Href: "https://" + host + "/", Host: host, Source: email.SourceHTMLAnchor}}}
		if got := check(urlBrandInUnrelatedDomain{}, m); len(got) != want {
			t.Errorf("%s: got %+v, want %d findings", host, got, want)
		}
	}
}

// TestPressureWording: a threat or deadline near a request is one LOW finding;
// each half alone is ordinary mail (#62).
func TestPressureWording(t *testing.T) {
	for _, tt := range []struct {
		name, subject, body string
		fires               bool
	}{
		{"English", "", "Your account will be suspended. Please verify your details.", true},
		{"request first", "", "Please verify your details or your account will be suspended.", true},
		{"pressure only in the subject", "Payment failed", "Update your payment method", true},
		{"German", "", "Best\u00e4tigen Sie Ihre Daten innerhalb von 24 Stunden.", true},
		{"Portuguese", "", "Evite a suspens\u00e3o do seu CPF: regularize agora.", true},
		{"French", "", "Votre compte sera suspendu. Cliquez ici.", true},
		{"across inline tags", "", "Your account <b>will be</b> suspended. <a href=\"https://x.example/\">Verify your details</a>", true},
		{"a hidden character inside a word", "", "Your account will be sus\u200bpended. Verify your details.", true},
		{"blank fillers for spaces", "", "Your account will\u3164be\u3164suspended. Verify\u3164your details.", true},
		{"lookalike letters", "", "Your account will be susp\u0435nded. V\u0435rify your details.", true},
		{"in capitals", "", "ACTION REQUIRED: CONFIRM YOUR ADDRESS", true},

		{"only pressure", "", "Your account will be suspended.", false},
		{"only a request", "", "Please verify your details.", false},
		{"far apart", "", "The road will be closed on Monday." + strings.Repeat(" More news from the club.", 20) + " Verify your details.", false},
		{"part of a word", "", "The unverify yourself, 124 hoursglass", false},
		{"a password reset", "Reset your password", "We received a request to reset your password. Click the button below. If you didn't ask for this, ignore this email.", false},
		{"a sign-in code", "Your code", "Enter your code 123456 to sign in. It works for 10 minutes.", false},
		{"an invoice", "Invoice 1204", "Please pay your invoice today. Thank you for your business.", false},
		{"an appointment", "Reminder", "Your appointment is on Friday. Please confirm your visit by phone.", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := severityOf(t, pressureWording{}, "From: a@acme.com\r\nMIME-Version: 1.0\r\nSubject: "+tt.subject, tt.body)
			if want := map[bool]pb.Severity{true: low}[tt.fires]; got != want {
				t.Errorf("got %v, want %v", got, want)
			}
		})
	}
}

// TestMoneyOffer: a sum of a million or more and a word such as "inheritance",
// or three such words, in a mail with nothing to click (#71).
func TestMoneyOffer(t *testing.T) {
	for _, tt := range []struct {
		name, body string
		fires      bool
	}{
		{"a sum in words", "You are the beneficiary of 9.5 million euros.", true},
		{"a sign after the sum", "Eine Erbschaft von 2.500.000 \u20ac", true},
		{"a sum with no separators", "An inheritance of $5000000", true},
		{"a sum in digits", "My late husband left $10,500,000.00 in a bank.", true},
		{"a European sum", "Als Beg\u00fcnstigter erhalten Sie 2.500.000,00 Euro.", true},
		{"a short sum", "A donation of US$5M was made in your name.", true},
		{"a currency after a few words", "An inheritance of 12 million United States Dollars", true},
		{"three such words and no sum", "I am a widow and want to donate the inheritance.", true},
		{"with a mailto link", `My late husband left 5 million dollars. <a href="mailto:x@evil.net">Write to me</a>`, true},

		{"an account number before a small sum", "Please donate to account 12345678, \u00a320 a month.", false},
		{"an account number right before a small sum", "Please donate to account 12345678 \u00a320 a month.", false},
		{"a length before a small sum", "We donated 10 m, 25 euros", false},
		{"a list of small sums", "Donate to our spring appeal: $25, 100, 250 or 500.", false},
		{"a column of small sums", "Donate: $25<br>100<br>250/500/750", false},
		{"one word in several forms", "Thank you for your donation. When you donate, our charity can do more with what was donated.", false},
		{"a pension form", "Please name a beneficiary. Beneficiaries can be a spouse or next of kin.", false},
		{"only a sum", "We closed the quarter with $4.2 million in sales.", false},
		{"only one word", "Thank you for your donation of $50.", false},
		{"a small sum", "The charity raised $1,250 at the fair.", false},
		{"two words", "Thank you for your donation to our charity.", false},
		{"a number that is no money", "The charity helped 2,500,000 people.", false},
		{"with a link", `The charity raised $5 million. <a href="https://charity.example/">Read more</a>`, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := severityOf(t, moneyOffer{}, "From: a@acme.com", tt.body)
			if want := map[bool]pb.Severity{true: medium}[tt.fires]; got != want {
				t.Errorf("got %v, want %v", got, want)
			}
		})
	}
}

// TestMailWords: what the wording rules read.
func TestMailWords(t *testing.T) {
	for _, tt := range []struct{ subject, body, want string }{
		{"Hi", "Ihr Konto l\u00e4uft ab!", " hi ihr konto lauft ab "},
		{"", "\u041f\u0440\u0438\u0432\u0435\u0442, Bob \u4f60\u597d 5", " pe bob 5 "}, // of a Russian word, only what looks Latin
		{"", "$5M in 24h", " usd 5 m in 24 h "},
		{"", "1,000.50 or 25, 100", " 1 000 50 or 25 , 100 "}, // a comma keeps two numbers apart
		{"", "$$$ \uff56\uff45\uff52\uff49\uff46\uff59 stra\u00dfe", " usd verify strasse "},
		{"", "See https://x.example/aQ4btc7Z now", " see now "},
		{"", "", " "},
	} {
		m := &email.Message{Subject: tt.subject, TextParts: []string{tt.body}}
		if got := mailWords(m); len(got) != 1 || got[0] != tt.want {
			t.Errorf("%q: got %q, want %q", tt.body, got, tt.want)
		}
		check(pressureWording{}, m)
		check(moneyOffer{}, m)
	}
}

// TestWordingOnHugeBody: the whole text is read, and a mail can be 25 MB.
func TestWordingOnHugeBody(t *testing.T) {
	for _, unit := range []string{"plain words ", "\u00fcn\u00efc\u00f6d\u00e9 w\u00f6rds ", "susp\u0435nded ", "will be 24 ", "1 000 000 ", "will be suspended ", "\ufdfa ", "$", "$1"} {
		m := &email.Message{From: addr("Ledger", "a@acme.com", "acme.com"), HTMLParts: []string{strings.Repeat(unit, 1<<20/len(unit))}}
		for _, r := range []Rule{pressureWording{}, moneyOffer{}, cryptoLure{}, displayNameBrandMismatch{}} {
			start := time.Now()
			check(r, m)
			if d := time.Since(start); d > 5*time.Second { // loose, for CI with -race
				t.Errorf("%s on %q: 1 MB took %v", r.ID(), unit, d)
			}
		}
	}
}

// TestFreeMailboxOrganization: a bank doesn't write from Gmail. A small
// business does, but its address has its name in it (#71).
func TestFreeMailboxOrganization(t *testing.T) {
	for _, tt := range []struct {
		from  string
		fires bool
	}{
		{"Banco do Brasil S.A <emmettg743@gmail.com>", true},
		{"Nubank - Bloqueio <plop77646@gmail.com>", true},
		{"Paid Customer <skm1970@gmail.com>", true},
		{"=?utf-8?Q?Notifica=C3=A7=C3=A3o?= <dsa858147@outlook.com>", true},
		{"P=?utf-8?Q?=D0=B0?=yPal <x1970@gmail.com>", true},
		{"[Pontos - 63600497739178] <johnny2g6cr@gmail.com>", true},
		{"Ledger Live <x77@live.com>", true}, // "live" is no sign of the provider
		{"123456789 <123456789@qq.com>", false},

		{"Xfinity Billing <online.communications@alerts.comcast.net>", false},
		{"Vodafone Customer Care <noreply@vodafone.de>", false},
		{"Sky Billing <no-reply@sky.com>", false},
		{"Sue McAfee <smc1970@gmail.com>", false},
		{"Smith Plumbing Invoices <smithplumbing@gmail.com>", false},
		{"Apple Tree Nursery <appletreenursery@gmail.com>", false},
		{"Rolling Bay Cycling Club <pgarcia@gmail.com>", false},
		{"St Mary's Church Office <revjones@gmail.com>", false},
		{"Bob Lee <blee1970@gmail.com>", false},
		{"Joe's Taxi 07700900123 <joestaxi@gmail.com>", false},
		{"Banco do Brasil <no-reply@bb.com.br>", false},
		{"<x1970@gmail.com>", false},
	} {
		got := severityOf(t, freeMailboxOrganization{}, "From: "+tt.from, "hi")
		if want := map[bool]pb.Severity{true: medium}[tt.fires]; got != want {
			t.Errorf("%s: got %v, want %v", tt.from, got, want)
		}
	}
}

// TestFreeMailboxEverydayBrand: "Ledger" on Gmail is as bad as any other brand
// there, once the mail is about it.
func TestFreeMailboxEverydayBrand(t *testing.T) {
	if got := severityOf(t, freeMailboxOrganization{}, "From: Ledger <x1970@gmail.com>\r\nSubject: Your recovery phrase", "hi"); got != medium {
		t.Errorf("got %v, want %v", got, medium)
	}
}
