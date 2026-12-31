package email

import (
	"bytes"
	"errors"
	"fmt"
	"path"
	"strings"

	"github.com/jhillyerd/enmime/v2"
)

// maxAttachedErrorBytes keeps the reason an attached email can't be read
// short: it can quote a whole line of that email.
const maxAttachedErrorBytes = 200

// oleHeader starts every Outlook .msg file (and old Office files).
var oleHeader = []byte("\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1")

var (
	errOutlookMsg = errors.New("this is an Outlook .msg file: save the email as .eml instead")
	errNotEmail   = errors.New("this is not an email: it has no header such as From, To or Subject")
)

// emailHeaders are headers at least one of which every real email has. A name
// a web page or program text could plausibly start a line with stays out.
var emailHeaders = map[string]bool{
	"from": true, "to": true, "cc": true, "subject": true, "date": true,
	"sender": true, "reply-to": true, "return-path": true, "delivered-to": true,
	"received": true, "message-id": true, "mime-version": true,
	"content-type": true, "authentication-results": true,
}

// checkFormat refuses files that aren't emails. The parser takes most of them
// for an email with only a body, and the report then says CLEAN (#75).
func checkFormat(raw []byte) error {
	if bytes.HasPrefix(raw, oleHeader) {
		return errOutlookMsg
	}
	for line := range bytes.Lines(raw) {
		line = bytes.TrimRight(line, "\r\n")
		if len(line) == 0 {
			break // the end of the headers
		}
		name, _, ok := bytes.Cut(line, []byte(":"))
		if ok && len(name) < 64 && emailHeaders[strings.ToLower(strings.TrimRight(string(name), " "))] {
			return nil
		}
	}
	return errNotEmail
}

// parseAttached reads the email attached to m, the way staff report phishing.
// Only a single one, one level deep, so the work stays at most double;
// otherwise it records why none was read. Whoever attached it could have
// written its Authentication-Results, so a pass there proves nothing. A
// failure from the trusted server counts: forging one gains a sender nothing.
func parseAttached(m *Message, env *enmime.Envelope, opts Options, nested bool) {
	if env.Root == nil {
		return
	}
	parts := env.Root.DepthMatchAll(isAttachedEmail)
	switch {
	case len(parts) == 0:
	case nested:
		m.AttachedSkipped = fmt.Sprintf("%s inside the attached one", countEmails(len(parts)))
	case len(parts) > 1:
		m.AttachedSkipped = fmt.Sprintf("%s, and only a single one is analyzed", countEmails(len(parts)))
	default:
		in, err := parse(parts[0].Content, opts, true)
		if err != nil {
			m.AttachedSkipped = "1 attached email could not be read: " + Clip(err.Error(), maxAttachedErrorBytes)
			return
		}
		m.Attached = in
	}
}

func countEmails(n int) string {
	if n == 1 {
		return "1 attached email"
	}
	return fmt.Sprintf("%d attached emails", n)
}

// isAttachedEmail goes by type or by name: some programs attach an .eml as a
// plain file. A .msg counts, so the report says that it wasn't read.
func isAttachedEmail(p *enmime.Part) bool {
	switch strings.ToLower(p.ContentType) {
	case "message/rfc822", "message/global", "application/vnd.ms-outlook":
		return true
	}
	ext := strings.ToLower(path.Ext(strings.TrimRight(p.FileName, ". ")))
	return ext == ".eml" || ext == ".msg"
}
