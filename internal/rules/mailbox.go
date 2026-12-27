package rules

import (
	"context"
	"strings"
	"unicode"

	pb "github.com/AidanL23/phishcheck/gen/go/phishcheck/v1"
	"github.com/AidanL23/phishcheck/internal/email"
)

// freeMailboxOrganization fires on "Banco do Brasil" <emmettg743@gmail.com>: a
// name that claims a bank, a brand or a case number, on a mailbox anyone can
// get (#71). MEDIUM, as many small businesses write from one; theirs has
// their name in the address, and that keeps the rule quiet.
type freeMailboxOrganization struct{}

func (freeMailboxOrganization) ID() string { return "FREE_MAILBOX_ORGANIZATION" }

// organizationWords in a sender's name claim a bank, an authority or a payment.
// Not "office", "team" or "support", which clubs and churches use too.
var organizationWords = func() map[string]bool {
	out := map[string]bool{}
	for w := range strings.FieldsSeq(`
		bank banco banque sparkasse payment payments refund billing invoice invoices customer wallet security police
		notification notificacao comunicado aviso protocolo atendimento resgate fatura restituicao pontos bloqueio
		policia gov`) {
		out[w] = true
	}
	return out
}()

func (r freeMailboxOrganization) Check(_ context.Context, m *email.Message) []Finding {
	// Providers send their own bills from these domains too, often from a
	// subdomain, where no one else has a mailbox.
	if m.From == nil || !mailboxProvider(m.From.RegisteredDomain) || m.From.Domain != m.From.RegisteredDomain {
		return nil
	}
	provider, _, _ := strings.Cut(m.From.Domain, ".")
	name := shortened(m.From.Name)
	local, _, _ := strings.Cut(m.From.Address, "@")
	local = plainLetters(local, false)
	words := nameWords(name) + disguisedWords(name)
	claims := len(brandsIn(words)) > 0 || len(brandsByWord(m, words)) > 0
	for _, p := range readName(foldLookalikes(noHidden(name)), false).parts {
		number := len(p) >= 5 && !strings.ContainsFunc(p, func(r rune) bool { return !unicode.IsDigit(r) })
		switch {
		case organizationWords[p] || number:
			claims = true
		case p == provider || len(p) >= 3 && !roleWords[p] && strings.Contains(local, p):
			return nil
		}
	}
	if !claims {
		return nil
	}
	return []Finding{{
		RuleID:      r.ID(),
		Severity:    pb.Severity_SEVERITY_MEDIUM,
		Description: "The sender's name claims an organization, but the address is a free mailbox that anyone can get",
		Evidence:    fromEvidence(m.From.Name, m.From.Address),
	}}
}
