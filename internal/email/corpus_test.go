//go:build real

// Corpus parse test. It only builds with -tags real, so the normal go test run and CI
// never see it: the corpus is gitignored and does not exist in a fresh clone.
//
//	go test -tags real ./internal/email/ -run TestParseCorpus -v -count=1 -timeout 30m
package email_test

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/AidanL23/phishcheck/internal/email"
)

// maxFailureRate is the 3.8 target: fewer than 5% of real emails may fail to parse.
// A failure is Parse returning an error or panicking. Problems Parse records in
// ParseErrors are reported but are not failures; that is the design working.
const maxFailureRate = 0.05

func TestParseCorpus(t *testing.T) {
	// PHISHCHECK_CORPUS points the test at another folder without a code change.
	root := os.Getenv("PHISHCHECK_CORPUS")
	if root == "" {
		root = filepath.Join("..", "..", "samples", "real")
	}

	var files []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && d.Name() == ".git" {
			return filepath.SkipDir // the clone's own git objects are not emails
		}
		if !d.IsDir() && strings.EqualFold(filepath.Ext(path), ".eml") {
			files = append(files, path)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", root, err)
	}
	if len(files) == 0 {
		t.Fatalf("no .eml files under %s; clone the corpus first", root)
	}

	failed := map[string][]string{} // failure category -> files that hit it
	soft := map[string][]string{}   // ParseErrors category -> files that hit it
	var withSoft int                // emails with at least one ParseError
	var noFrom, badUTF8 []string    // parsed but From is nil; a ParseError that is not valid UTF-8

	for _, path := range files {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err) // an I/O problem, not a parser result: stop
		}
		m, perr := parseSafely(raw)
		if perr != nil {
			c := category(perr.Error())
			failed[c] = append(failed[c], path)
			continue
		}
		// nil From is not counted as a failure: some real mail has no From header,
		// and message.go documents nil for that. Spot-check the examples to confirm.
		if m.From == nil {
			noFrom = append(noFrom, path)
		}
		if len(m.ParseErrors) > 0 {
			withSoft++
		}
		for _, pe := range m.ParseErrors {
			c := category(pe)
			soft[c] = append(soft[c], path)
			// Invalid UTF-8 here would make proto.Marshal fail when the report is built,
			// so the worker would fail the whole job over one bad header.
			if !utf8.ValidString(pe) {
				badUTF8 = append(badUTF8, path)
			}
		}
	}

	nFail := 0
	for _, ps := range failed {
		nFail += len(ps)
	}

	rate := float64(nFail) / float64(len(files))

	t.Logf("parsed %d emails: %d failed (%.2f%%), %d with ParseErrors, %d with nil From, %d with non-UTF-8 ParseErrors",
		len(files), nFail, rate*100, withSoft, len(noFrom), len(badUTF8))
	for _, c := range byCount(failed) {
		t.Logf("FAIL  x%-4d %q  e.g. %s", len(failed[c]), c, examples(failed[c]))
	}
	for i, c := range byCount(soft) {
		if i == 10 {
			t.Logf("SOFT  ... %d more categories", len(soft)-10)
			break
		}
		t.Logf("SOFT  x%-4d %q  e.g. %s", len(soft[c]), c, examples(soft[c]))
	}
	if len(noFrom) > 0 {
		t.Logf("NOFROM e.g. %s", examples(noFrom))
	}
	if len(badUTF8) > 0 {
		t.Logf("UTF8  e.g. %s", examples(badUTF8))
	}

	if rate >= maxFailureRate {
		t.Errorf("failure rate %.2f%% is at or above the %.0f%% target", rate*100, maxFailureRate*100)
	}
}

// parseSafely turns a panic into an error, so one bad email is counted instead of
// stopping the run. Trust setting is irrelevant here: this measures parsing only.
func parseSafely(raw []byte) (m *email.Message, err error) {
	defer func() {
		if r := recover(); r != nil {
			m, err = nil, fmt.Errorf("panic: %v", r)
		}
	}()
	return email.Parse(raw, email.Options{})
}

// category groups messages that differ only in their quoted, attacker-supplied part:
// everything from the first double quote on is dropped, then it is cut to 80 bytes.
func category(s string) string {
	if i := strings.IndexByte(s, '"'); i >= 0 {
		s = s[:i]
	}
	s = strings.TrimRight(s, ": ")
	if len(s) > 80 {
		s = s[:80]
	}
	return strings.ToValidUTF8(s, "?") // the cut can split a multi-byte character
}

// byCount returns the map's keys, most frequent first, ties broken alphabetically.
func byCount(m map[string][]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if len(m[keys[i]]) != len(m[keys[j]]) {
			return len(m[keys[i]]) > len(m[keys[j]])
		}
		return keys[i] < keys[j]
	})
	return keys
}

// examples names up to three files, by base name, so a category can be inspected.
func examples(paths []string) string {
	n := min(3, len(paths))
	names := make([]string, n)
	for i := range n {
		names[i] = filepath.Base(paths[i])
	}
	return strings.Join(names, ", ")
}
