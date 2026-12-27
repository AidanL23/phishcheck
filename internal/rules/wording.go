package rules

import (
	"bytes"
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode"

	pb "github.com/AidanL23/phishcheck/gen/go/phishcheck/v1"
	"github.com/AidanL23/phishcheck/internal/email"
)

// Wording rules: what the mail says (#62, #71). Wording is easy to change, so
// these are supporting evidence and none is enough alone. cryptoLure, in
// crypto.go, also looks at the sender.

// currencySigns become words, so that a sum keeps its currency.
var currencySigns = map[rune]string{'$': "usd", '€': "eur", '£': "gbp"}

// mailWords returns what the mail says, once for each body part, with the
// subject before it: lowercase words without accents, single-spaced, with a
// space at each end. Hidden characters are dropped and lookalike letters
// folded, so a disguised word reads as a person sees it. Other letters of
// other alphabets are left out. A comma between two numbers says they are apart, as
// in "$25, 100, 250", and not one, as in "1,000,000".
func mailWords(m *email.Message) []string {
	bodies := slices.Clone(m.TextParts)
	for _, h := range m.HTMLParts {
		bodies = append(bodies, shownText(h))
	}
	if len(bodies) == 0 {
		bodies = []string{""}
	}
	for i, body := range bodies {
		bodies[i] = plainWords(m.Subject + "\n" + webAddress.ReplaceAllString(body, " "))
	}
	return bodies
}

// webAddress matches a URL, which mailWords leaves out: a random token in one
// can hold any short word, as "btc" is in "aQ4btc7Zx".
var webAddress = regexp.MustCompile(`https?://\S+`)

// plainWords is mailWords for one text. It goes character by character, as
// normalizing a text first can make it 18 times longer, and one can be 25 MB.
func plainWords(s string) string {
	const space, letter, digit = 0, 1, 2
	out := make([]byte, 1, len(s)+2)
	out[0] = ' '
	last := space  // what out ends in
	apart := false // since the last digit came more than one "1,000"-style separator
	separators := 0
	end := func() {
		if last != space {
			out = append(out, ' ')
			last = space
		}
	}
	for _, r := range s {
		var plain string
		if r < unicode.MaxASCII {
			plain = commonLetters[r][0]
		} else if (invisible(r) || unicode.Is(unicode.Mn, r)) && !strings.ContainsRune(fillers, r) {
			continue // it may be inside a word
		} else if l, ok := lookalikes[r]; ok {
			plain = commonLetters[l][0]
		} else {
			plain = plainLetters(string(r), false)
		}
		if plain == "" {
			if r >= unicode.MaxASCII && unicode.IsLetter(r) && !strings.ContainsRune(fillers, r) {
				continue // of another alphabet: dropped, but no gap
			}
			end()
			if sign := currencySigns[r]; sign != "" {
				// "Account 12345678, £20" is two numbers.
				if apart && endsInDigit(out) {
					out = append(out, ", "...)
				}
				if !bytes.HasSuffix(out, []byte(" "+sign+" ")) {
					out = append(append(out, sign...), ' ')
				}
				apart, separators = false, 0
				continue
			}
			separators++
			apart = apart || separators > 1 || !strings.ContainsRune(" .,'\u00a0\u202f\u2019", r)
			continue
		}
		kind := letter
		if plain[0] <= '9' {
			kind = digit
		}
		if last != kind {
			end() // "5M" and "24h" are two words
		}
		if kind == digit && apart && endsInDigit(out) {
			out = append(out, ", "...)
		}
		apart, separators = false, 0
		out = append(out, plain...)
		last = kind
	}
	end()
	return string(out)
}

// endsInDigit reports whether the last word plainWords wrote is a number.
func endsInDigit(out []byte) bool {
	return len(out) > 1 && out[len(out)-1] == ' ' && out[len(out)-2] >= '0' && out[len(out)-2] <= '9'
}

// phrases finds many phrases in one pass: the first word of each leads to the
// phrases that start with it.
type phrases map[string][]string

func newPhrases(list string) phrases {
	out := phrases{}
	for p := range strings.SplitSeq(list, "\n") {
		if p = strings.TrimSpace(p); p != "" {
			first, _, _ := strings.Cut(p, " ")
			out[first] = append(out[first], p)
		}
	}
	return out
}

// at returns the phrase that text starts with, or "". word is its first word.
func (ps phrases) at(text, word string) string {
	for _, p := range ps[word] {
		if strings.HasPrefix(text, p) && text[len(p)] == ' ' { // mailWords ends in a space
			return p
		}
	}
	return ""
}

// pressureWording fires on a threat or a deadline close to a request: "your
// account will be suspended" and "verify your details". Either one alone is
// ordinary mail. LOW: honest account mail can say both. The phrases are from
// phishing read by hand and from counts in the work lists; one that honest mail
// used as often was dropped.
type pressureWording struct{}

func (pressureWording) ID() string { return "PRESSURE_WORDING" }

var pressurePhrases = newPhrases(`
	will be suspended
	been suspended
	is suspended
	be restricted
	been restricted
	been blocked
	have blocked
	be blocked
	be locked
	been locked
	be deleted
	be deactivated
	been deactivated
	be terminated
	will be closed
	be permanently
	losing access
	lose access
	avoid suspension
	avoid interruption
	avoid service
	in 24 hours
	in 48 hours
	within 24 hours
	within 48 hours
	next 24 hours
	immediate action
	urgent action
	action required
	action is required
	final notice
	final warning
	final reminder
	last warning
	last reminder
	has expired
	payment failed
	payment has failed
	unauthorized access
	unusual sign in
	gesperrt
	eingeschrankt
	24 stunden
	48 stunden
	lauft ab
	lauft heute ab
	abgelaufen
	letzte erinnerung
	letzte mahnung
	dringend
	sperrung
	zahlung fehlgeschlagen
	24 horas
	48 horas
	suspensao
	suspenso
	suspensa
	bloqueio
	bloqueado
	bloqueada
	sera cancelado
	sera cancelada
	pendencia
	pendencias
	apreensao
	multa
	expiram
	expira hoje
	ultima chance
	ultimo aviso
	24 heures
	48 heures
	suspendu
	ete bloque
	sera bloque
	sera desactive
	a expire
	dernier rappel
	dernier avis
	derniere chance`)

var requestPhrases = newPhrases(`
	verify your
	verify my
	confirm your
	validate your
	unlock your
	restore access
	restore your
	reactivate
	renew your
	renew now
	renew subscription
	upgrade your wallet
	keep your account
	update your payment
	update your billing
	update your account
	update your wallet
	update your information
	update your card
	review your payment
	review your billing
	review document
	review and sign
	complete your verification
	click the button
	click the link
	click on the link
	click here to
	button below
	link below
	bestatigen sie
	verifizieren sie
	aktualisieren sie
	uberprufen sie
	klicken sie
	melden sie sich
	jetzt aktualisieren
	jetzt bestatigen
	acesse sua conta
	acesse o link
	clique no
	clique em
	clique aqui
	confirme seu
	confirme sua
	confirme seus
	confirme suas
	atualize seu
	atualize sua
	regularize
	regularizar
	verifique
	desbloqueio
	desbloquear
	para confirmar
	efetue o pagamento
	pague agora
	cliquez
	confirmez votre
	confirmez vos
	confirmer votre
	verifiez votre
	verifiez vos
	mettez a jour
	mettre a jour
	connectez vous`)

// maxPhraseGap is how many bytes may be between a threat and a request, about
// 50 words. A long newsletter has both somewhere.
const maxPhraseGap = 300

func (r pressureWording) Check(_ context.Context, m *email.Message) []Finding {
	for _, said := range mailWords(m) {
		if pressure, request := near(said, pressurePhrases, requestPhrases); pressure != "" {
			return []Finding{{
				RuleID:      r.ID(),
				Severity:    pb.Severity_SEVERITY_LOW,
				Description: "The text puts pressure on the reader and asks for something: a threat or deadline next to a request",
				Evidence:    fmt.Sprintf("%q near %q", pressure, request),
			}}
		}
	}
	return nil
}

// near returns the first phrase of a and of b that are at most maxPhraseGap
// apart in said, in either order, or two empty strings.
func near(said string, a, b phrases) (inA, inB string) {
	var last [2]string // the last phrase of each
	var ends [2]int    // where each ends
	for i, word := range wordsOf(said) {
		for kind, list := range [2]phrases{a, b} {
			p := list.at(said[i:], word)
			if p == "" {
				continue
			}
			last[kind], ends[kind] = p, i+len(p)
			if other := 1 - kind; last[other] != "" && i-ends[other] <= maxPhraseGap {
				return last[0], last[1]
			}
		}
	}
	return "", ""
}

// moneyOffer fires on an offer of a fortune in a mail with nothing to click:
// the inheritance and lottery scams, which want a reply. "Million" alone won't
// do, as 3% of old office mail has it; it takes a sum of a million or more and
// one word of such a story, or three of those words. MEDIUM.
type moneyOffer struct{}

func (moneyOffer) ID() string { return "MONEY_OFFER" }

// windfallPhrases are all five letters or longer; Check compares the first five.
var windfallPhrases = newPhrases(`
	beneficiary
	beneficiaries
	inheritance
	next of kin
	late husband
	widow
	orphanage
	charity
	donate
	donated
	donation
	lottery
	unclaimed
	consignment
	atm card
	compensation fund
	compensation payment
	business proposal
	foreign partner
	begunstigte
	begunstigter
	erbschaft
	spende
	beneficiario
	heranca
	falecido
	viuva
	caridade
	doacao
	loteria
	beneficiaire`)

func (r moneyOffer) Check(_ context.Context, m *email.Message) []Finding {
	if slices.ContainsFunc(m.Links, func(l email.Link) bool { return l.Host != "" && l.Source != email.SourceHTMLImg }) {
		return nil
	}
	for _, said := range mailWords(m) {
		var found []string // different windfall phrases
		var s sum
		for i, word := range wordsOf(said) {
			// "Donate" and "donation" are one clue, so they count once.
			if p := windfallPhrases.at(said[i:], word); p != "" && len(found) < 3 &&
				!slices.ContainsFunc(found, func(f string) bool { return f[:5] == p[:5] }) {
				found = append(found, p)
			}
			s.read(word)
		}
		if len(found) == 0 || !s.fortune && len(found) < 3 {
			continue
		}
		evidence := fmt.Sprintf("%q", found)
		if s.fortune {
			evidence += " and a sum of a million or more"
		}
		return []Finding{{
			RuleID:      r.ID(),
			Severity:    pb.Severity_SEVERITY_MEDIUM,
			Description: "The text offers a fortune, such as an inheritance or a donation, and has no link: replying is the trap",
			Evidence:    evidence,
		}}
	}
	return nil
}

// wordsOf yields each word of what mailWords returned, and where it starts.
func wordsOf(said string) func(yield func(int, string) bool) {
	return func(yield func(int, string) bool) {
		for i := 1; i < len(said); {
			n := strings.IndexByte(said[i:], ' ')
			if n < 0 || !yield(i, said[i:i+n]) {
				return
			}
			i += n + 1
		}
	}
}

// sum looks for a sum of a million or more, word by word: "usd 10 500 000",
// "9 5 million euros", "5 million united states dollars".
type sum struct {
	fortune  bool // one was found
	currency bool // the word before, or the one before the number, is a currency
	digits   int  // of the number being read, 0 outside one
	million  bool // that number is a million or more
}

var (
	currencies = map[string]bool{"usd": true, "eur": true, "euro": true, "euros": true, "gbp": true, "pounds": true, "dollar": true, "dollars": true, "dolares": true}
	millions   = map[string]bool{"million": true, "millions": true, "millionen": true, "milhoes": true, "millones": true, "billion": true, "m": true, "mio": true}
	// betweenSum may stand between a number and its currency.
	betweenSum = map[string]bool{"of": true, "de": true, "us": true, "united": true, "states": true, "american": true}
)

func (s *sum) read(word string) {
	switch {
	case unicode.IsDigit(rune(word[0])):
		switch {
		case s.digits > 0 && len(word) == 3: // "500" in "10 500 000"
			s.digits += 3
		case s.digits > 0 && len(word) <= 2: // the decimals of "9 5 million"
		default:
			s.currency = s.currency && s.digits == 0
			s.digits = len(word)
			s.million = false
		}
		// Seven digits in one run are as likely an account number, unless a
		// currency comes before them.
		s.million = s.million || s.digits >= 7 && (len(word) < 7 || s.currency)
	case s.digits > 0 && millions[word]:
		s.million, s.digits = true, 0 // the next number is another one
	case currencies[word]:
		s.fortune = s.fortune || s.million
		*s = sum{fortune: s.fortune, currency: true}
	case s.million && betweenSum[word]:
	default:
		*s = sum{fortune: s.fortune}
	}
	s.fortune = s.fortune || s.million && s.currency
}
