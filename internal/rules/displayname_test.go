package rules

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/AidanL23/phishcheck/internal/email"
)

// TestDisplayNameObfuscated: hidden characters inside a word and lookalike
// letters fire; emoji and names really written in another script must not.
func TestDisplayNameObfuscated(t *testing.T) {
	for _, tt := range []struct {
		name, from string
		want       int
	}{
		{"Cyrillic o in a Latin word", "Crypt\u043e.com", 1},
		{"Cyrillic capital", "\u0420ayPal", 1},
		{"Greek omicron", "Micros\u03bfft", 1},
		{"Cherokee capital", "\u13b7icrosoft", 1},
		{"Armenian n", "Krake\u0578", 1},
		{"zero-width space", "Pay\u200bPal", 1},
		{"run of variation selectors", "Cr\U000e0139\U000e0139ypto", 1},
		{"soft hyphen", "Pay\u00adPal", 1},
		{"Hangul filler", "Pay\u3164Pal", 1},
		{"hidden inside a Cyrillic word", "\u0421\u0431\u200b\u0435\u0440", 1},
		{"both tricks, one finding", "P\u200b\u0430yPal", 1},
		{"hidden before a digit", "Office\u200b365", 1},
		{"hidden between styled letters", "\U0001d40f\u200b\U0001d41a\U0001d432\U0001d40f\U0001d41a\U0001d425", 1},
		{"control character", "Pay\x00Pal", 1},
		{"Cherokee L and Cyrillic e", "\u13de\u0435dg\u0435r", 1},
		{"Tai Le u", "O\u1959tl\u03bf\u043ek", 1},
		{"Cyrillic e with a descender", "Prim\u04bd", 1},
		{"Cyrillic p with a tick", "\u048faypal", 1},
		{"Greek lunate sigma", "\u03f9oinbase", 1},

		{"plain", "Jane Doe", 0},
		{"accents", "Jos\u00e9 N\u00fa\u00f1ez", 0},
		{"decomposed accents", "Jose\u0301 Nu\u0301n\u0303ez", 0},
		{"emoji with variation selector", "Sale\u2764\ufe0fNow", 0},
		{"emoji joined with ZWJ", "Dev \U0001f469\u200d\U0001f4bb Team", 0},
		{"tag-sequence flag", "\U0001f3f4\U000e0067\U000e0062\U000e0065\U000e006e\U000e0067\U000e007f England", 0},
		{"Cyrillic", "\u0418\u0432\u0430\u043d \u041f\u0435\u0442\u0440\u043e\u0432", 0},
		{"Cyrillic and Latin words", "\u0421\u0431\u0435\u0440 Bank", 0},
		{"Latin prefix on a Cyrillic word", "Web\u0438\u043d\u0430\u0440", 0},
		{"Greek", "\u0393\u03b9\u03ce\u03c1\u03b3\u03bf\u03c2", 0},
		{"Armenian", "\u0531\u0580\u0561\u0574 \u054d\u0561\u0580\u0578\u0575\u0561\u0576", 0},
		{"micro sign", "\u00b5Torrent", 0},
		{"Japanese with Latin", "\u682a\u5f0f\u4f1a\u793eABC", 0},
		{"Persian with ZWNJ", "\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645", 0},
		{"Hindi with ZWJ", "\u0915\u094d\u200d\u0937", 0},
		{"direction mark at the end", "Jane Doe\u200e", 0},
		{"BOM at the start", "\ufeffJane Doe", 0},
		{"letter-like emoji with variation selector", "\u2139\ufe0fInfo Brand\u2122\ufe0fShop", 0},
		{"keycap emoji", "Top 1\ufe0f\u20e30\ufe0f\u20e3 Deals", 0},
		{"Greek with lunate sigma", "\u03f9\u03bf\u03c6\u03af\u03b1", 0},
		// Windows-1252 text labeled ISO-8859-1: the apostrophe becomes U+0092.
		{"Cyrillic with a trademark sign", "\u041c\u0422\u0421\u2122", 0},
		{"Cyrillic with a service mark", "\u041c\u0422\u0421\u2120", 0},
		{"Cyrillic with a numero sign", "\u0421\u0410\u041c \u2116\u0422\u0421", 0},
		{"Cyrillic with an information emoji", "\u041c\u0422\u0421\u2139\ufe0f", 0},
		{"Cyrillic with a circled M emoji", "\u041c\u0422\u0421\u24c2\ufe0f", 0},
		{"mislabeled apostrophe", "Dick\u0092s Sporting Goods", 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			m := &email.Message{From: addr(tt.from, "a@evil.net", "evil.net")}
			if got := check(displayNameObfuscated{}, m); len(got) != tt.want {
				t.Errorf("%+q: got %+v, want %d findings", tt.from, got, tt.want)
			}
		})
	}

	if got := check(displayNameObfuscated{}, &email.Message{}); len(got) != 0 {
		t.Errorf("no From: got %+v, want none", got)
	}
}

// TestNameChecksWithoutAddress: the name is what the reader sees, so it is
// checked even when no address can be read (#68).
func TestNameChecksWithoutAddress(t *testing.T) {
	for _, tt := range []struct {
		rule       Rule
		from, want string // want "" means no finding
	}{
		{displayNameBrandMismatch{}, "PayPal Support <>", `"PayPal Support" <address unreadable> (brand: paypal)`},
		{displayNameBrandMismatch{}, "PayPal Support", `"PayPal Support" <address unreadable> (brand: paypal)`},
		{displayNameBrandMismatch{}, "Jane Doe <>", ""},
		// The brand's own mail, with an address only a person can read.
		{displayNameBrandMismatch{}, "PayPal <service @paypal.com>", ""},
		{displayNameBrandMismatch{}, "PayPal <service@paypal.com.>", ""},
		{displayNameBrandMismatch{}, "PayPal <service@mail.paypal.com>>", ""},
		{displayNameBrandMismatch{}, "PayPal <mailto:service@paypal.com>", ""},
		{displayNameBrandMismatch{}, "PayPal <x y@paypal.com.evil.net>", `"PayPal" <address unreadable> (brand: paypal)`},
		// Only what was written as the address can say so.
		{displayNameBrandMismatch{}, "PayPal <x y@evil.net> @paypal.com", `"PayPal" <address unreadable> (brand: paypal)`},
		{displayNameBrandMismatch{}, "PayPal <x y@evil.net> (@paypal.com)", `"PayPal" <address unreadable> (brand: paypal)`},
		{displayNameBrandMismatch{}, "PayPal <service@paypal.com evil.net>", `"PayPal" <address unreadable> (brand: paypal)`},
		{displayNameBrandMismatch{}, `PayPal <x y@evil.net> "<@paypal.com"`, `"PayPal" <address unreadable> (brand: paypal)`},
		{displayNameBrandMismatch{}, "PayPal <x y@evil.net (@paypal.com)>", `"PayPal" <address unreadable> (brand: paypal)`},
		{displayNameBrandMismatch{}, `"PayPal @paypal.com" <s7673>`, `"PayPal @paypal.com" <address unreadable> (brand: paypal)`},
		{displayNameObfuscated{}, "P\u0430yPal <a@b@c.com>", `<address unreadable> reads as "PayPal", spelled "P\u0430yPal"`},
		{displayNameObfuscated{}, "PayPal <>", ""},
	} {
		m, err := email.Parse([]byte("From: "+tt.from+"\r\n\r\nhi\r\n"), email.Options{})
		if err != nil {
			t.Fatal(err)
		}
		got := check(tt.rule, m)
		if tt.want == "" && len(got) == 0 {
			continue
		}
		if len(got) != 1 || got[0].Evidence != tt.want {
			t.Errorf("%s %s: got %q, want %q", tt.rule.ID(), tt.from, got, tt.want)
		}
	}
}

// TestAddedBrands: each brand added for #42 and #51 fires on an impersonation
// and stays quiet on its own domains.
func TestAddedBrands(t *testing.T) {
	for _, tt := range []struct {
		name, from, domain, brand string // brand "" means no finding
	}{
		{"correios", "Correios Aduana", "encomenda.online", "correios"},
		{"correios itself", "Correios", "correios.com.br", ""},
		{"portugal's post, also correios", "CTT Correios", "ctt.pt", ""},
		{"bradesco", "Bradesco Prime", "outlook.com", "bradesco"},
		{"bradesco in a dotted name", "banco.bradesco", "evil.net", "bradesco"},
		{"bradesco itself", "Bradesco", "bradesco.com.br", ""},
		{"bradesco under its own TLD", "Banco Bradesco", "banco.bradesco", ""},
		{"ledger phrase", "Ledger Support", "info.com", "ledger"},
		{"ledger phrase with a sign", "Ledger Live™", "evil.net", "ledger"},
		{"ledger itself", "Ledger Live", "ledger.com", ""},
		{"ledger's French domain", "Ledger Support", "ledger.fr", ""},
		{"ledger's old domain", "Ledger Wallet", "ledgerwallet.com", ""},
		{"ledger alone is a word", "Ledger", "evil.net", ""},
		{"accounting ledger", "General Ledger Team", "example.org", ""},
		{"trust wallet", "Trust Wallet", "trust-wallet.com", "trustwallet"},
		{"trustwallet run together", "TrustWallet App", "evil.net", "trustwallet"},
		{"trust wallet itself", "Trust Wallet", "trustwallet.com", ""},
		{"metamask", "MetaMask Support", "wonolo.com", "metamask"},
		{"metamask itself", "MetaMask", "metamask.io", ""},
		{"metamask's .com", "MetaMask", "metamask.com", ""},
		{"mercado pago", "Mercado Pago", "hotmail.com", "mercadopago"},
		{"mercadopago run together", "MercadoPago", "evil.net", "mercadopago"},
		{"mercado pago itself", "Mercado Pago", "mercadopago.com.br", ""},
		{"mercado pago in Argentina", "Mercado Pago", "mercadopago.com.ar", ""},
		{"mercado pago from mercado livre", "Mercado Pago", "mercadolivre.com.br", ""},
		{"detran", "Detran - Aviso Urgente", "evil.net", "detran"},
		{"detran with a state", "DETRAN-SP Notifica", "hotmail.com", "detran"},
		{"detran from no real domain", "Alerta Detran", "", "detran"},
		{"detran from another gov.br domain", "Detran - Alerta", "cnhregular.gov.br", "detran"},
		{"detran from a .com.br", "Detran", "detran.com.br", "detran"},
		{"detran.gov.br has no state", "Detran", "detran.gov.br", "detran"},
		{"detran itself", "Detran-SP", "detran.sp.gov.br", ""},
		{"detran in another state", "DETRAN/DF", "detran.df.gov.br", ""},
		{"detran in Goias", "Detran-GO", "goias.gov.br", ""},
		{"receita federal", "Receita Federal - Tributos", "evil.net", "receitafederal"},
		{"receita federal itself", "Receita Federal", "rfb.gov.br", ""},
		{"receita federal staff, under the Ministry of Finance", "Receita Federal", "fazenda.gov.br", ""},
		{"receita federal on a state treasury's domain", "Receita Federal", "fazenda.sp.gov.br", "receitafederal"},
		{"mercado livre", "Mercado Livre", "evil.net", "mercadopago"},
		{"mercado livre itself", "Mercado Livre", "mercadolivre.com.br", ""},
		{"coinbase", "Coinbase Support", "eventbrite.com", "coinbase"},
		{"coinbase itself", "Coinbase", "coinbase.com", ""},
		{"nubank", "Nubank - Bloqueio", "gmail.com", "nubank"},
		{"nubank's marketing", "Nubank", "marketingnubank.com.br", ""},
		{"itau with an accent", "Ita\u00fa Cart\u00f5es", "evil.net", "itau"},
		{"itaucard", "Itaucard Pontos", "gmail.com", "itau"},
		{"banco do brasil's card", "Ourocard - Cod. 586", "gmail.com", "bancodobrasil"},
		{"banco do brasil itself", "Banco do Brasil", "bb.com.br", ""},
		{"lidl", "LIDL Gewinnspiel", "evil.net", "lidl"},
		{"lidl in another country", "Lidl", "lidl.co.uk", ""},
		{"lidl under its own TLD", "Lidl", "info.lidl", ""},
		{"adac", "ADAC-Mitgliederservice", "evil.net", "adac"},
		{"temu's mail domain", "Temu", "temuemail.com", ""},
		{"the home depot", "The Home Depot", "evil.net", "homedepot"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			m := &email.Message{From: addr(tt.from, "a@"+tt.domain, tt.domain)}
			got := check(displayNameBrandMismatch{}, m)
			if tt.brand == "" {
				if len(got) != 0 {
					t.Errorf("got %+v, want none", got)
				}
				return
			}
			if len(got) != 1 || !strings.Contains(got[0].Evidence, "(brand: "+tt.brand+")") {
				t.Errorf("got %+v, want one finding for %s", got, tt.brand)
			}
		})
	}
}

// TestBrandInDisguisedName: the brand rule reads a disguised name as a person would.
func TestBrandInDisguisedName(t *testing.T) {
	for _, tt := range []struct {
		name, from, domain, brand string // brand "" means no finding
	}{
		{"Cyrillic a", "P\u0430yPal", "evil.net", "paypal"},
		{"Cyrillic capital that only looks Latin as a capital", "\u0420ayPal \u0412ank", "evil.net", "paypal"},
		{"Hangul filler", "Pay\u3164Pal", "evil.net", "paypal"},
		{"Hangul filler as a space", "Wells\u3164Fargo", "evil.net", "wellsfargo"},
		{"halfwidth filler as a space", "Bank\uffa0of\uffa0America", "evil.net", "bankofamerica"},
		{"Cyrillic capital I as an l", "Paypa\u0406", "evil.net", "paypal"},
		{"palochka as an l", "Paypa\u04c0", "evil.net", "paypal"},
		{"Greek capital iota as an l", "App\u0399e", "evil.net", "apple"},
		{"Cyrillic capital I as both l and i", "\u0406\u0406nkedIn", "evil.net", "linkedin"},
		{"control character", "Pay\x00Pal", "evil.net", "paypal"},
		{"Cyrillic p with a tick", "\u048faypal", "evil.net", "paypal"},
		{"bold capital iota as an l", "Paypa\U0001d6b0", "evil.net", "paypal"},
		{"lunate sigma and a filler", "Mi\u03f2ro\u3164soft", "evil.net", "microsoft"},
		{"trademark sign", "PayPal\u2122", "evil.net", "paypal"},
		{"information emoji", "\u2139\ufe0fPayPal Support", "evil.net", "paypal"},
		{"circled M emoji", "\u24c2\ufe0fPayPal", "evil.net", "paypal"},
		{"information sign as an i", "L\u2139nkedIn", "evil.net", "linkedin"},
		{"circled M as an M", "\u24c2\ufe0ficrosoft", "evil.net", "microsoft"},
		{"circled letters", "\u24c5\u24d0\u24e8\u24c5\u24d0\u24db", "evil.net", "paypal"},
		{"control character as a space", "PayPal\x01Support", "evil.net", "paypal"},
		{"own domain ends in crypto.com", "My-Crypto.com", "my-crypto.com", ""},
		{"another site that ends in crypto.com", "Learn-Crypto.com", "learn-crypto.net", ""},
		{"brand before -crypto.com", "PayPal-Crypto.com", "evil.net", "paypal"},
		{"crypto.com after a dash", "Support - Crypto.com", "evil.net", "crypto.com"},
		{"own domain and disguised crypto.com", "My-Crypto.com Cryp\u3164to.com", "my-crypto.com", "crypto.com"},
		{"crypto.com on a domain anyone can register", "Crypto.com Security", "crypto.com.co", "crypto.com"},
		{"crypto com, as in Portuguese", "Crypto com Maria", "maria.com.br", ""},
		{"crypto.community", "Crypto.community", "example.org", ""},
		{"crypto.com from a domain that ends in it", "Crypto.com", "my-crypto.com", "crypto.com"},
		{"own domain and crypto.com", "My-Crypto.com at Crypto.com", "my-crypto.com", "crypto.com"},
		{"name runs past the own domain", "crypto.com-support.net", "com-support.net", "crypto.com"},
		{"Latin i is not an l", "Appie", "example.org", ""},
		{"Latin l is not an i", "LCloud", "example.org", ""},
		{"Latin l next to a disguised word", "LCloud D\u0406Y", "evil.net", ""},
		{"disguised word in a phrase", "Chase On\u0406ine", "evil.net", "chase"},
		{"Latin i next to a Ukrainian name", "\u0406\u0432\u0430\u043d Appie", "example.org", ""},
		{"crypto.com", "Crypto.com Security", "evil.net", "crypto.com"},
		{"crypto.com disguised", "Crypt\u043e.c\u043em", "evil.net", "crypto.com"},
		{"crypto.com itself", "Crypto.com", "crypto.com", ""},
		{"the word crypto", "Crypto Weekly", "example.org", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			m := &email.Message{From: addr(tt.from, "a@"+tt.domain, tt.domain)}
			got := check(displayNameBrandMismatch{}, m)
			if tt.brand == "" {
				if len(got) != 0 {
					t.Errorf("got %+v, want none", got)
				}
				return
			}
			if len(got) != 1 || !strings.Contains(got[0].Evidence, "(brand: "+tt.brand+")") {
				t.Errorf("got %+v, want one finding for %s", got, tt.brand)
			}
		})
	}
}

// TestBrandInMalformedName: a word that can't be decoded doesn't hide a brand
// in the words around it.
func TestBrandInMalformedName(t *testing.T) {
	for _, from := range []string{
		`=?UTF-8?B?UGF5UGFs?= "=?UTF-8?Q?Support?="`,
		`=?UTF-8?B?UGF5UGFs?= "=?bogus?Q?x?="`,
		`=?UTF-8?B?UGF5UGFs?= =?bogus?Q?x?=`,
	} {
		m, err := email.Parse([]byte("From: "+from+" <a@evil.net>\n\nhi"), email.Options{})
		if err != nil {
			t.Fatal(err)
		}
		if got := check(displayNameBrandMismatch{}, m); len(got) != 1 {
			t.Errorf("%s (read as %q): got %+v, want one finding", from, m.From.Name, got)
		}
	}
}

// TestAddressInMalformedName: the same for an address in the name, while the
// sender's own address stays quiet, also with the next word glued on.
func TestAddressInMalformedName(t *testing.T) {
	for _, tt := range []struct {
		from string
		want int
	}{
		{`"=?UTF-8?Q?service=40paypal.com?=" <a@evil.net>`, 1},
		{`=?UTF-8?Q?jane=40x.com?= "=?UTF-8?Q?Smith?=" <jane@x.com>`, 0},
		// Decoding drops the space: "jane@x.comSmith".
		{`"=?UTF-8?Q?jane=40x.com?= =?UTF-8?Q?Smith?=" <jane@x.com>`, 0},
		{`"=?UTF-8?Q?jane=40mail.x.com?= =?UTF-8?Q?Smith?=" <jane@x.com>`, 0},
		{`"=?UTF-8?Q?service=40paypal.com?=" <a@paypal.co>`, 1}, // not glue: .com is real
		{`"=?UTF-8?Q?service=40paypal.com?= =?UTF-8?Q?Support?=" <a@evil.net>`, 1},
	} {
		m, err := email.Parse([]byte("From: "+tt.from+"\n\nhi"), email.Options{})
		if err != nil {
			t.Fatal(err)
		}
		if got := check(displayNameEmbeddedAddress{}, m); len(got) != tt.want {
			t.Errorf("%s: got %+v, want %d findings", tt.from, got, tt.want)
		}
	}
}

// TestDisguiseChecksOnHugeName: a name can be as long as the email, 25 MB, and
// the job has 50 s. Without maxNameBytes, 2 MB of U+FDFA, which NFKC expands to
// 18 characters, took 24 s.
func TestDisguiseChecksOnHugeName(t *testing.T) {
	for _, unit := range []string{"a ", "\u0430a ", "\U0001d41a", "\ufdfa", "crypto.com-", "a\u200b\u3164\u0301"} {
		from := addr(strings.Repeat(unit, 2<<20/len(unit)), "a@evil.net", "evil.net")
		start := time.Now()
		disguisedWords(shortened(from.Name))
		check(displayNameObfuscated{}, &email.Message{From: from})
		if d := time.Since(start); d > 10*time.Second { // loose, for CI with -race
			t.Errorf("%+q: took %v", unit, d)
		}
	}
}

// TestPaddingDoesNotHideName: the length limit counts what a reader sees, so
// blanks and hidden characters can't push the name past it.
func TestPaddingDoesNotHideName(t *testing.T) {
	for _, pad := range []string{" ", "\u200b", "\u3164", "\u0301", "\x01", "\u2800", "\u0081", "\u20dd", "\u0903", "\u200b\u3164\ufe0f \u2060"} {
		name := "Hi " + strings.Repeat(pad, 1<<20/len(pad)) + " P\u0430yPal jane@paypal.com"
		m := &email.Message{From: addr(name, "a@evil.net", "evil.net")}
		for _, r := range []Rule{displayNameBrandMismatch{}, displayNameObfuscated{}, displayNameEmbeddedAddress{}} {
			if got := check(r, m); len(got) != 1 {
				t.Errorf("%s after %+q padding: got %d findings, want 1", r.ID(), pad, len(got))
			}
		}
	}
	// Nor can a long name lose what the plain reading finds.
	for _, name := range []string{
		strings.Repeat("x ", maxNameBytes) + "PayPal jane@paypal.com",
		strings.Repeat(" ", maxNameBytes) + "PayPal\u200b\x01Support jane@paypal.com",
	} {
		m := &email.Message{From: addr(name, "a@evil.net", "evil.net")}
		for _, r := range []Rule{displayNameBrandMismatch{}, displayNameEmbeddedAddress{}} {
			if got := check(r, m); len(got) != 1 {
				t.Errorf("%s at the end of a long name: got %d findings, want 1", r.ID(), len(got))
			}
		}
	}
	// A gap and a hidden character in one run are both kept.
	name := strings.Repeat("a ", maxNameBytes/4) + "Wells\u200b\u200b\u3164\u3164Fargo" + strings.Repeat(" ", maxNameBytes)
	m := &email.Message{From: addr(name, "a@evil.net", "evil.net")}
	if got := check(displayNameBrandMismatch{}, m); len(got) != 1 {
		t.Errorf("gap in a long name: got %d findings, want 1", len(got))
	}
}

// TestCutDropsHalfWord: the cut must not leave half a word or domain, which can
// read as something else: "a@mail.x.c" isn't x.com, and "Upscale" isn't UPS.
func TestCutDropsHalfWord(t *testing.T) {
	for _, unit := range []string{"a@mail.x.com ", "a@mail\u200b.x.com, ", "Upscale "} {
		for shift := range len(unit) { // so the cut lands on every byte of unit
			name := strings.Repeat("-", shift) + " " + strings.Repeat(unit, 2*maxNameBytes/len(unit))
			m := &email.Message{From: addr(name, "a@x.com", "x.com")}
			for _, r := range []Rule{displayNameBrandMismatch{}, displayNameEmbeddedAddress{}} {
				if got := check(r, m); len(got) != 0 {
					t.Errorf("%s: %q cut at shift %d: got a finding, want none", r.ID(), unit, shift)
				}
			}
		}
	}
	// With no word end in reach, keep the cut name: the brand is still visible.
	m := &email.Message{From: addr("P\u0430yPal-"+strings.Repeat("a-", maxNameBytes), "a@evil.net", "evil.net")}
	if got := check(displayNameBrandMismatch{}, m); len(got) != 1 {
		t.Errorf("PayPal in one long word: got %d findings, want 1", len(got))
	}
}

// TestNameReadingsStayApart: the readings of a name must not join into a
// phrase that none has: "365 Office" twice in a row has "Office 365" in it.
func TestNameReadingsStayApart(t *testing.T) {
	m, err := email.Parse([]byte("From: 365 Office <a@example.org>\n\nhi"), email.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if got := check(displayNameBrandMismatch{}, m); len(got) != 0 {
		t.Errorf("got %+v, want none", got)
	}
}

// TestOddCharacterEndsWord: a control or unassigned character ends a word or a
// domain, as a space does. Only the disguise checks may drop it: gluing on the
// next word would hide a brand or a domain, or make a sender's own address look
// like another domain's.
func TestOddCharacterEndsWord(t *testing.T) {
	for _, c := range []string{"\x01", "\u0081", "\u2065", "\ufff0", "\U000e0080"} {
		own := &email.Message{
			From:  addr("jane@x.com"+c+"Smith", "jane@x.com", "x.com"),
			Links: []email.Link{{Href: "http://evil.net/", Host: "evil.net", Text: "paypal.com" + c + "login", Source: email.SourceHTMLAnchor}},
		}
		if got := check(linkTextMismatch{}, own); len(got) != 1 {
			t.Errorf("link text with %+q: got %+v, want one finding", c, got)
		}
		if got := check(displayNameEmbeddedAddress{}, own); len(got) != 0 {
			t.Errorf("own address with %+q: got %+v, want none", c, got)
		}
		brand := &email.Message{From: addr("PayPal"+c+"Support", "a@evil.net", "evil.net")}
		if got := check(displayNameBrandMismatch{}, brand); len(got) != 1 {
			t.Errorf("brand with %+q: got %+v, want one finding", c, got)
		}
	}
}

// TestObfuscatedEvidenceStartsWithAddress: a long disguise is clipped in the
// report, and must not take the sender's address with it.
func TestObfuscatedEvidenceStartsWithAddress(t *testing.T) {
	m := &email.Message{From: addr("P"+strings.Repeat("\U000e0139", 300)+"ayPal", "a@evil.net", "evil.net")}
	got := check(displayNameObfuscated{}, m)
	if len(got) != 1 || !strings.HasPrefix(got[0].Evidence, `<a@evil.net> reads as "PayPal", spelled "P\U000e0139`) {
		t.Errorf("got %+v, want one finding that starts with the address", got)
	}
}

// TestDisguisedNameIsSuspicious is the name of phishing_pot sample-12766
// (issue #26), through the parser: with no link findings it must still score
// SUSPICIOUS, and the evidence must show both tricks.
func TestDisguisedNameIsSuspicious(t *testing.T) {
	raw := "From: \"=?UTF-8?B?Q3LzoIS586CEufOghLl586CEufOghLnzoIS5cPOghLnzoIS586CEuXTQvi5j86CEufOghLnzoIS50L5tIFNl86CEuWN1cvOghLlpdHkgTvOghLlvdGnzoIS5Y2XzoIS5?=\" <a@example.org>\n\nhi"
	m, err := email.Parse([]byte(raw), email.Options{})
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	obfuscated := displayNameObfuscated{}.Check(context.Background(), m)
	if len(obfuscated) != 1 {
		t.Fatalf("DISPLAY_NAME_OBFUSCATED: got %+v, want 1 finding", obfuscated)
	}
	for _, want := range []string{`reads as "Crypto.com Security Notice"`, `\U000e0139`, `\u043e`} {
		if !strings.Contains(obfuscated[0].Evidence, want) {
			t.Errorf("evidence %s does not contain %s", obfuscated[0].Evidence, want)
		}
	}
	all := append(obfuscated, displayNameBrandMismatch{}.Check(context.Background(), m)...)
	if got := Score(all); got.Total != suspiciousAt {
		t.Errorf("score = %d, want %d (SUSPICIOUS) from %+v", got.Total, suspiciousAt, all)
	}
}

// TestNameGapsAndJoins: the gaps a reader sees in a name, and the characters
// that join or end a word, for the sender rules (#44). Each From goes
// through email.Parse, so quoted encoded names are read as a client shows them.
func TestNameGapsAndJoins(t *testing.T) {
	const brand, obfuscated, embedded = "DISPLAY_NAME_BRAND_MISMATCH", "DISPLAY_NAME_OBFUSCATED", "DISPLAY_NAME_EMBEDDED_ADDRESS"
	for _, tt := range []struct {
		name, from string
		want       []string
	}{
		{"filler after the sender's own address", "\"jane@x.com\u3164Smith\" <jane@x.com>", []string{obfuscated}},
		{"filler after another address", "\"john@example.com\u3164Smith\" <jane@x.com>", []string{embedded, obfuscated}},
		// A client may draw a filler as nothing, so a domain split by one
		// is still another domain (review of PR #53).
		{"filler inside another domain", "\"billing@acme\u3164corp.com\" <x@evil.net>", []string{embedded, obfuscated}},
		{"filler inside a brand's domain", "\"service@pay\u3164pal.com\" <x@evil.net>", []string{embedded, brand, obfuscated}},
		{"filler inside the sender's own TLD", "\"alerts@secure.co\u3164m\" <x@secure.co>", []string{embedded, obfuscated}},
		{"unassigned run after a non-ASCII letter", "\u00c3\u0081\u008dcaro <a@x.com>", nil},
		{"Windows-1252 apostrophe", "Dick\u0092s Sporting Goods <a@dicks.com>", nil},
		{"superscript TM", "PayPal\u1d40\u1d39 <a@evil.net>", []string{brand}},
		{"letter-class apostrophe", "P\u0430ypal\u02bcs Support <a@evil.net>", []string{brand, obfuscated}},
		{"letter-class apostrophe in a name", "O\u02bcBrien <a@example.org>", nil},
		{"brand against Chinese", "P\u0430yPal\u5b98\u65b9 <a@evil.net>", []string{brand, obfuscated}},
		{"brand against Japanese", "Amazon\u30ab\u30b9 <a@evil.net>", []string{brand}},
		{"Chinese before a brand", "\u5b98\u65b9PayPal <a@evil.net>", []string{brand}},
		{"small palochka as an l", "\u04cfCloud <a@evil.net>", []string{brand, obfuscated}},
		{"small palochka as an i", "L\u04cfnkedIn <a@evil.net>", []string{brand, obfuscated}},
		{"real spaces never join a brand", "\"=?UTF-8?Q?Linked_In=E3=85=A4Group?=\" <a@example.org>", []string{obfuscated}},
		// Clients drop the space between encoded-words, so the reader sees an
		// address at x.comacme.inc or secure.corp-bank.com, as main reports
		// (review of PR #53, reversing #44's exception for the first).
		{"own address, then an encoded word", "\"=?UTF-8?Q?jane@x.com?= =?UTF-8?Q?Acme.Inc?=\" <jane@x.com>", []string{embedded}},
		{"own address stretched into another domain", "\"=?UTF-8?Q?alerts@secure.co?= =?UTF-8?Q?rp-bank.com?=\" <x@secure.co>", []string{embedded}},
		// Joined, the letters make a real TLD: the reader sees jane@x.company
		// and alerts@mybank.com, other domains (review of PR #53).
		{"own address, then letters of a real TLD", "\"=?UTF-8?Q?jane@x.co?= =?UTF-8?Q?Mpany?=\" <jane@x.co>", []string{embedded}},
		{"own address stretched into .com", `"=?utf-8?Q?alerts@mybank.co?=" "=?utf-8?Q?m?=" <a@mybank.co>`, []string{embedded}},
		{"another address split across words", "\"=?UTF-8?Q?support@example?= =?UTF-8?Q?.com?=\" <a@evil.net>", []string{embedded}},
		{"unassigned character, quoted and encoded", "\"=?UTF-8?B?UGF5UGFs4oGlU3VwcG9ydA==?=\" <a@evil.net>", []string{brand, obfuscated}},
		{"noncharacter, quoted and encoded", "\"=?UTF-8?B?UGF5UGFs77+wU3VwcG9ydA==?=\" <a@evil.net>", []string{brand, obfuscated}},
		{"unassigned tag, quoted and encoded", "\"=?UTF-8?B?UGF5UGFs86CCgFN1cHBvcnQ=?=\" <a@evil.net>", []string{brand, obfuscated}},
		{"Cyrillic name and a circled R", "\u041c\u0422\u0421\u24c7 <a@mts.ru>", nil},
		{"Cyrillic name and a circled M", "\u041c\u0422\u0421\u24c2 <a@mts.ru>", nil},
		{"Cyrillic name and a TEL sign", "\u041c\u0422\u0421\u2121 <a@mts.ru>", nil},
		{"circled letter next to a disguised word", "\u24c5\u0430ypal <a@evil.net>", []string{brand, obfuscated}},
		// Review of #44: circled letters inside a Cyrillic disguise are letters.
		{"circled letters among Cyrillic lookalikes", "=?UTF-8?Q?=E2=93=85=D0=B0=D1=83=E2=93=85=D0=B0=E2=93=81?= <a@evil.com>", []string{brand, obfuscated}},
		// UTF-8 labeled ISO-8859-1 puts unassigned1252 characters after Ã or Ñ.
		{"UTF-8 name labeled ISO-8859-1", "=?ISO-8859-1?Q?=C3=8Dcaro_Silva?= <a@example.org>", nil},
		{"UTF-8 Cyrillic name labeled ISO-8859-1", "=?ISO-8859-1?Q?=D0=90=D0=BB=D0=B5=D0=BA=D1=81=D0=B0=D0=BD=D0=B4=D1=80?= <a@example.org>", nil},
		// Found comparing random names with main: an unassigned character still
		// parts words, and a circled letter reads as a letter.
		{"unassigned character before a disguised brand", "=?UTF-8?Q?=D0=9C=D0=A2=D0=A1=C2=81P=D0=B0yPal?= <a@acmeshop.com>", []string{brand, obfuscated}},
		{"circled letter between Cyrillic and Latin", "\u0430\u24c1PayPal <a@evil.net>", []string{obfuscated}},
		{"brand in the last base64 group", "=?utf-8?B?U2VjdXJlIFBheVBhbA?= <a@evil.net>", []string{brand}},
		{"crypto com split by a filler, no dot", "Cryp\u3164to com\u3164Suporte <a@evil.net>", []string{obfuscated}},
		// A sign that ends a word ends the brand; NFKC would spell it as
		// letters stuck to the brand (review of PR #53).
		{"circled R after a brand", "\"PayPal\u24c7 Support\" <a@evil.net>", []string{brand}},
		{"circled M at the end", "\"PayPal\u24c2\" <a@evil.net>", []string{brand}},
		{"circled R after a brand, its own sender", "\"PayPal\u24c7\" <service@paypal.com>", nil},
		{"circled R starting a brand", "\"\u24c7eceita Federal\" <a@evil.net>", []string{brand}},
		{"circled R between a Cyrillic lookalike and a brand", "\u0443\u24c7Detran <a@evil.net>", []string{brand}},
		{"circled R between another Cyrillic letter and a brand", "\u0436\u24c7PayPal <a@evil.net>", []string{brand}},
		{"circled R between a brand and a Cyrillic word", "PayPal\u24c7\u0436\u0443\u043a <a@evil.net>", []string{brand}},
		{"circled R before a Cyrillic name", "\u24c7\u041c\u0422\u0421 <a@mts.ru>", nil},
		{"circled R among Cyrillic lookalikes", "\u041c\u0435\u24c7\u0441\u0430\u0501\u043e Pago <a@evil.net>", []string{brand, obfuscated}},
		{"brand in circled letters, then circled R", "\"\u24b6\u24c2\u24b6\u24cf\u24c4\u24c3\u24c7\" <a@evil.net>", []string{brand}},
		{"brand in circled letters, one of them M", "\"\u24b6\u24c2\u24b6\u24cf\u24c4\u24c3\" <a@evil.net>", []string{brand}},
		{"TEL sign after a brand", "DHL\u2121 <a@evil.net>", []string{brand}},
		{"trademark after the sender's own address", "\"jane@x.com\u2122\" <jane@x.com>", nil},
		{"circled R inside a brand", "\"Me\u24c7cado Pago\" <a@evil.net>", []string{brand}},
		// A label after the sender's own domain is another domain, not a join.
		{"own address, then another domain's labels", "\"=?UTF-8?Q?a=40x.com?= =?UTF-8?Q?.paypal.com?=\" <a@x.com>", []string{brand, embedded}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			m, err := email.Parse([]byte("From: "+tt.from+"\r\n\r\nhi\r\n"), email.Options{})
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, r := range []Rule{displayNameBrandMismatch{}, displayNameEmbeddedAddress{}, displayNameObfuscated{}} {
				if len(r.Check(context.Background(), m)) > 0 {
					got = append(got, r.ID())
				}
			}
			slices.Sort(got)
			want := slices.Sorted(slices.Values(tt.want))
			if !slices.Equal(got, want) {
				t.Errorf("got %v, want %v", got, want)
			}
		})
	}
}

// TestDomainMatch: a * in a brand domain stands for exactly one label (#51).
func TestDomainMatch(t *testing.T) {
	for _, tt := range []struct {
		pattern, registered string
		want                bool
	}{
		{"rfb.gov.br", "rfb.gov.br", true},
		{"rfb.gov.br", "xrfb.gov.br", false},
		{"detran.*.gov.br", "detran.sp.gov.br", true},
		{"detran.*.gov.br", "detran.gov.br", false},
		{"detran.*.gov.br", "detran..gov.br", false},
		{"detran.*.gov.br", "detran.a.b.gov.br", false},
		{"detran.*.gov.br", "xdetran.sp.gov.br", false},
		{"detran.*.gov.br", "detran.sp.gov.br.evil.net", false},
	} {
		if got := domainMatch(tt.pattern, tt.registered); got != tt.want {
			t.Errorf("domainMatch(%q, %q) = %v, want %v", tt.pattern, tt.registered, got, tt.want)
		}
	}
}
