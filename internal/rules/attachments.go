package rules

import (
	"context"
	"fmt"
	"path"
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
