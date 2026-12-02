package email

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"

	"github.com/jhillyerd/enmime/v2"
)

// magicLen covers the longest signature Day 4 checks: OLE, D0 CF 11 E0 A1 B1 1A E1.
const magicLen = 8

// parseAttachments records metadata for every non-body part. enmime sorts
// parts into three lists, and payloads can hide in any of them.
func parseAttachments(m *Message, env *enmime.Envelope) {
	// An octet-stream part marked inline lands in both Attachments and
	// Inlines; without this it would be reported twice.
	seen := make(map[*enmime.Part]bool)
	for _, list := range [][]*enmime.Part{env.Attachments, env.Inlines, env.OtherParts} {
		for _, p := range list {
			if seen[p] || isBody(p) {
				continue
			}
			seen[p] = true
			m.Attachments = append(m.Attachments, newAttachment(p))
		}
	}
}

// isBody reports whether p is message text that enmime listed as an inline,
// e.g. a text/plain part with "Content-Disposition: inline". Those are
// already in TextParts/HTMLParts. A filename means it's a file, not a body.
func isBody(p *enmime.Part) bool {
	return p.FileName == "" &&
		p.Disposition != "attachment" &&
		(p.ContentType == "text/plain" || p.ContentType == "text/html")
}

// newAttachment hashes the content and keeps only metadata.
func newAttachment(p *enmime.Part) Attachment {
	sum := sha256.Sum256(p.Content)
	return Attachment{
		// Kept as sent: a traversal path is evidence. proto3 needs valid UTF-8.
		Filename:    strings.ToValidUTF8(p.FileName, "\uFFFD"),
		ContentType: strings.ToValidUTF8(p.ContentType, "\uFFFD"),
		Size:        int64(len(p.Content)),
		SHA256:      hex.EncodeToString(sum[:]),
		// Copy, don't slice: p.Content[:8] would keep the whole file in memory
		// for as long as the Message lives.
		Magic: append([]byte(nil), p.Content[:min(len(p.Content), magicLen)]...),
	}
}
