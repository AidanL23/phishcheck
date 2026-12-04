package rules

import (
	"bytes"
	"context"
	"fmt"
	"path"
	"slices"
	"strings"

	pb "github.com/AidanL23/phishcheck/gen/go/phishcheck/v1"
	"github.com/AidanL23/phishcheck/internal/email"
)

// Attachment rules: what a file would do if the recipient opened it.
// They read only Attachment metadata; the bytes were dropped at parse time.

// attachmentName reduces a filename to what Windows would save, and splits it
// into the name before the last extension (stem) and that extension (ext,
// lowercased, "" if none).
func attachmentName(filename string) (stem, ext string) {
	// Kits send "..\..\x.exe". On Linux, filepath.Base only splits on "/", so
	// "\" would stay in the name; turn it into "/" and use path.Base instead.
	name := path.Base(strings.ReplaceAll(filename, `\`, "/"))
	// Windows drops trailing dots and spaces on save, so "x.exe. " runs as x.exe.
	name = strings.ToLower(strings.TrimRight(name, ". "))
	ext = path.Ext(name)
	return strings.TrimSuffix(name, ext), ext
}

// attachmentEvidence is the filename as sent (a traversal path is itself
// evidence) plus the declared type. quoteClip shows hidden characters such as
// a right-to-left override as \u202e instead of letting them reorder the text.
func attachmentEvidence(a email.Attachment) string {
	return fmt.Sprintf("%s (%s)", quoteClip(a.Filename), a.ContentType)
}

// attachmentRiskyType fires on file types that run code, or hand the victim
// something that does, when opened. Severity comes from the map.
type attachmentRiskyType struct{}

func (attachmentRiskyType) ID() string { return "ATTACHMENT_RISKY_TYPE" }

var riskyTypes = map[string]pb.Severity{
	// Executables and scripts: run on double-click.
	".exe": pb.Severity_SEVERITY_HIGH, ".scr": pb.Severity_SEVERITY_HIGH,
	".js": pb.Severity_SEVERITY_HIGH, ".vbs": pb.Severity_SEVERITY_HIGH,
	".bat": pb.Severity_SEVERITY_HIGH, ".cmd": pb.Severity_SEVERITY_HIGH,
	".ps1": pb.Severity_SEVERITY_HIGH, ".lnk": pb.Severity_SEVERITY_HIGH,
	// Disk images and archives: wrap the real payload so mail filters don't
	// see it; ISO/IMG were also used to dodge Mark-of-the-Web.
	".iso": pb.Severity_SEVERITY_HIGH, ".img": pb.Severity_SEVERITY_HIGH,
	".zip": pb.Severity_SEVERITY_HIGH, ".rar": pb.Severity_SEVERITY_HIGH,
	".7z": pb.Severity_SEVERITY_HIGH,
	// Macro-enabled Office: one "Enable content" click runs VBA.
	".docm": pb.Severity_SEVERITY_HIGH, ".xlsm": pb.Severity_SEVERITY_HIGH,
	".pptm": pb.Severity_SEVERITY_HIGH,
	// MEDIUM: no code on open by themselves, but used for local credential
	// forms and HTML smuggling (.html/.htm) or to embed a clickable payload (.one).
	".html": pb.Severity_SEVERITY_MEDIUM, ".htm": pb.Severity_SEVERITY_MEDIUM,
	".one": pb.Severity_SEVERITY_MEDIUM,
}

func (r attachmentRiskyType) Check(_ context.Context, m *email.Message) []Finding {
	var out []Finding
	for _, a := range m.Attachments {
		_, ext := attachmentName(a.Filename)
		sev, ok := riskyTypes[ext] // no filename means ext is "", which never matches
		if !ok {
			continue
		}
		out = append(out, Finding{
			RuleID:      r.ID(),
			Severity:    sev,
			Description: "Attachment is a file type that can run code or hide a payload",
			Evidence:    attachmentEvidence(a),
		})
	}
	return out
}

// attachmentDoubleExtension fires on invoice.pdf.exe: Windows hides known
// extensions by default, so the victim sees "invoice.pdf" and opens a program.
type attachmentDoubleExtension struct{}

func (attachmentDoubleExtension) ID() string { return "ATTACHMENT_DOUBLE_EXTENSION" }

// decoyExts are what the victim is meant to think the file is.
var decoyExts = map[string]bool{
	".pdf": true, ".doc": true, ".docx": true, ".xls": true, ".xlsx": true,
	".jpg": true, ".jpeg": true, ".png": true, ".txt": true,
}

// executableExts are the real types behind the decoy: only ones that run on
// double-click. Archives are left out, because "report.pdf.zip" is how
// people normally send a zipped PDF. Keep in step with riskyTypes' first group.
var executableExts = map[string]bool{
	".exe": true, ".scr": true, ".js": true, ".vbs": true,
	".bat": true, ".cmd": true, ".ps1": true, ".lnk": true,
}

func (r attachmentDoubleExtension) Check(_ context.Context, m *email.Message) []Finding {
	var out []Finding
	for _, a := range m.Attachments {
		stem, ext := attachmentName(a.Filename)
		if !executableExts[ext] {
			continue
		}
		// TrimRight catches "invoice.pdf          .exe": the spaces push .exe
		// out of view in a narrow column, and Windows keeps them in the name.
		if !decoyExts[path.Ext(strings.TrimRight(stem, " "))] {
			continue
		}
		out = append(out, Finding{
			RuleID:      r.ID(),
			Severity:    pb.Severity_SEVERITY_HIGH,
			Description: "Attachment name shows a document type, but its real extension runs code",
			Evidence:    attachmentEvidence(a),
		})
	}
	return out
}

// fileKind is what an attachment's first bytes say it really is.
type fileKind string

const (
	kindPE  fileKind = "PE"
	kindPDF fileKind = "PDF"
	kindZIP fileKind = "ZIP"
	kindELF fileKind = "ELF"
	kindOLE fileKind = "OLE"
)

// magicTable is the 5-entry signature table. It's our own on purpose:
// http.DetectContentType lives in net/http, which §4.4 bans from the worker.
// label is the evidence text: the bytes as an analyst would grep for them.
var magicTable = []struct {
	kind  fileKind
	magic []byte
	label string
}{
	{kindPE, []byte("MZ"), "MZ (Windows executable)"},
	{kindPDF, []byte("%PDF"), "%PDF (PDF document)"},
	{kindZIP, []byte("PK\x03\x04"), `PK\x03\x04 (ZIP archive or Office 2007+ file)`},
	{kindELF, []byte("\x7fELF"), `\x7fELF (Linux executable)`},
	// All 8 bytes, not just D0 CF 11 E0: fewer false matches, and Magic holds 8.
	{kindOLE, []byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1}, "D0 CF 11 E0 (legacy Office or MSI file)"},
}

// sniffMagic returns the kind and evidence label for the first matching
// signature, or "" if none match. A Magic shorter than a signature can't match.
func sniffMagic(b []byte) (fileKind, string) {
	for _, s := range magicTable {
		if bytes.HasPrefix(b, s.magic) {
			return s.kind, s.label
		}
	}
	return "", ""
}

// expectedKinds lists what each extension's content is allowed to be.
// Extensions not listed only fire on executable content (see Check).
var expectedKinds = map[string][]fileKind{
	".exe": {kindPE}, ".scr": {kindPE}, ".dll": {kindPE}, ".cpl": {kindPE}, ".com": {kindPE},
	".so": {kindELF}, ".elf": {kindELF},
	".pdf": {kindPDF},
	".zip": {kindZIP},
	// OOXML is a ZIP, but a password-protected one is saved as an OLE container.
	".docx": {kindZIP, kindOLE}, ".xlsx": {kindZIP, kindOLE}, ".pptx": {kindZIP, kindOLE},
	".docm": {kindZIP, kindOLE}, ".xlsm": {kindZIP, kindOLE}, ".pptm": {kindZIP, kindOLE},
	".doc": {kindOLE}, ".xls": {kindOLE}, ".ppt": {kindOLE}, ".msg": {kindOLE}, ".msi": {kindOLE},
}

// attachmentContentMismatch fires when the first bytes contradict the
// filename, e.g. a Windows executable named invoice.pdf. That is deliberate
// disguise, usually to get past extension-based mail filters.
type attachmentContentMismatch struct{}

func (attachmentContentMismatch) ID() string { return "ATTACHMENT_CONTENT_MISMATCH" }

func (r attachmentContentMismatch) Check(_ context.Context, m *email.Message) []Finding {
	var out []Finding
	for _, a := range m.Attachments {
		got, label := sniffMagic(a.Magic)
		if got == "" {
			continue // content not in the table: nothing to contradict
		}
		_, ext := attachmentName(a.Filename)
		if ext == "" {
			continue // no extension means the name makes no claim
		}
		executable := got == kindPE || got == kindELF
		want, known := expectedKinds[ext]
		if known && slices.Contains(want, got) {
			continue // content matches the name
		}
		// .jar, .odt, .epub, .apk are all ZIPs; only executables are worth
		// flagging under an extension the table doesn't know.
		if !known && !executable {
			continue
		}
		// HIGH for a disguised executable: it shows intent even though Windows
		// won't run invoice.pdf on double-click. Other mismatches stay MEDIUM.
		sev := pb.Severity_SEVERITY_MEDIUM
		if executable {
			sev = pb.Severity_SEVERITY_HIGH
		}
		out = append(out, Finding{
			RuleID:      r.ID(),
			Severity:    sev,
			Description: "Attachment content does not match its file extension",
			Evidence:    attachmentEvidence(a) + ", content starts with " + label,
		})
	}
	return out
}
