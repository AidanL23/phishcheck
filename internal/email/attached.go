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
// written its Authentication-Results, so a DMARC pass there excuses nothing.
// A failure from the trusted server counts: forging one can't lower the score.
func parseAttached(m *Message, env *enmime.Envelope, opts Options, nested bool) {
	if env.Root == nil {
		return
	}
	parts := env.Root.DepthMatchAll(isAttachedEmail)
	msgs := env.Root.DepthMatchAll(isOutlookMsg)
	if len(msgs) > 0 {
		m.skipAttached(fmt.Sprintf("%d Outlook .msg %s, which can't be read", len(msgs), plural(len(msgs), "file")))
	}
	attached := fmt.Sprintf("%d attached %s", len(parts), plural(len(parts), "email"))
	switch {
	case len(parts) == 0:
	case nested:
		m.skipAttached(attached + " inside the attached one")
	case len(parts) > 1:
		m.skipAttached(attached + ", and only a single one is analyzed")
	default:
		in, err := parse(parts[0].Content, opts, true)
		if err != nil {
			m.skipAttached(attached + " could not be read: " + Clip(err.Error(), maxAttachedErrorBytes))
			return
		}
		m.Attached = in
	}
}

func (m *Message) skipAttached(why string) {
	if m.AttachedSkipped != "" {
		m.AttachedSkipped += "; "
	}
	m.AttachedSkipped += why
}

func plural(n int, word string) string {
	if n == 1 {
		return word
	}
	return word + "s"
}

// isEmailType reports whether a part of this type is an email.
func isEmailType(mtype string) bool {
	return strings.EqualFold(mtype, "message/rfc822") || strings.EqualFold(mtype, "message/global")
}

// isAttachedEmail goes by type or by name: some programs attach an .eml as a
// plain file. In a digest, a part with no type is an email (RFC 2046, 5.1.5).
func isAttachedEmail(p *enmime.Part) bool {
	switch {
	case isEmailType(p.ContentType):
		return true
	case p.ContentType == "" && p.Parent != nil && p.Parent.ContentType == "multipart/digest":
		return true
	}
	return attachedExt(p) == ".eml"
}

// isOutlookMsg finds the .msg files, which can't be read. They are counted
// apart, so one doesn't stop a readable email beside it from being analyzed.
func isOutlookMsg(p *enmime.Part) bool {
	return !isEmailType(p.ContentType) &&
		(strings.EqualFold(p.ContentType, "application/vnd.ms-outlook") || attachedExt(p) == ".msg")
}

// attachedExt is the extension of a part's file name, lowercased. A multipart
// only holds other parts, so its name means nothing.
func attachedExt(p *enmime.Part) string {
	if strings.HasPrefix(p.ContentType, "multipart/") {
		return ""
	}
	return strings.ToLower(path.Ext(strings.TrimRight(p.FileName, ". ")))
}
