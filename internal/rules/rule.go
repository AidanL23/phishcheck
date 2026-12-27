// Package rules holds the checks that turn a parsed Message into findings.
package rules

import (
	"context"

	pb "github.com/AidanL23/phishcheck/gen/go/phishcheck/v1"
	"github.com/AidanL23/phishcheck/internal/email"
)

// Finding is one thing a rule noticed. Points are not here: scoring
// reads a weight table keyed by RuleID, so tuning never touches rule code.
type Finding struct {
	RuleID      string      // stable ID such as "REPLY_TO_MISMATCH"; scoring and dedupe key on it
	Severity    pb.Severity // the proto enum, so the report needs no conversion; UNSPECIFIED is a rule bug
	Description string      // what the rule means, same text every time it fires
	ReplyTo     bool        // it is about a Reply-To address, not the sender's own
	Evidence    string      // the exact header, URL or filename that fired it; untrusted, clean() before printing
}

// Rule is one check. Check must not modify m (rules share it) and returns nil
// when nothing fires. It may return several findings, e.g. one per bad URL.
type Rule interface {
	ID() string
	Check(ctx context.Context, m *email.Message) []Finding
}
