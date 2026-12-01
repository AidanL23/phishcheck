package email_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/AidanL23/phishcheck/internal/email"
)

// go test runs each package from its own directory, so the samples are two levels up.
var samplesDir = filepath.Join("..", "..", "samples", "synthetic")

// TestParseEverySample is the parser's regression net. Every .eml in samples/synthetic/
// must parse without an error or a panic and produce a From, under both trust settings.
// New samples are picked up automatically; there is nothing to register.
func TestParseEverySample(t *testing.T) {
	files, err := filepath.Glob(filepath.Join(samplesDir, "*.eml"))
	if err != nil {
		t.Fatal(err)
	}
	if len(files) == 0 {
		// Without this check, a wrong path would make the test pass with zero cases
		t.Fatalf("no .eml files in %s", samplesDir)
	}

	for _, path := range files {
		for _, trusted := range []string{"mx.example.com", ""} {
			t.Run(filepath.Base(path)+"/trusted="+trusted, func(t *testing.T) {
				// A panic would kill the whole test binary and hide which file caused it.
				// Recover it here so the failure names the sample.
				defer func() {
					if r := recover(); r != nil {
						t.Fatalf("Parse panicked: %v", r)
					}
				}()

				raw, err := os.ReadFile(path)
				if err != nil {
					t.Fatalf("read: %v", err)
				}
				m, err := email.Parse(raw, email.Options{TrustedAuthserv: trusted})
				if err != nil {
					t.Fatalf("Parse returned an error: %v", err)
				}
				if m == nil || m.From == nil {
					t.Fatal("Parse returned a nil Message or nil From")
				}
				// Parse errors are allowed (they become PARSE_ERROR findings), so log them
				// instead of failing. They show up with -v.
				for _, pe := range m.ParseErrors {
					t.Logf("parse error: %s", pe)
				}
			})
		}
	}
}
