package analyze_test

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/AidanL23/phishcheck/internal/analyze"
	"github.com/AidanL23/phishcheck/internal/dnstest"
)

// update rewrites the golden files from the current output. Read the git diff
// afterwards: -update accepts whatever the code does, including a bug.
var update = flag.Bool("update", false, "rewrite testdata/golden")

// healthyDNS gives every domain an MX and an SPF record, so the goldens show
// what the email itself triggers. The DNS rules have their own tests.
func healthyDNS(domains ...string) *dnstest.Resolver {
	r := &dnstest.Resolver{MX: map[string][]*net.MX{}, TXT: map[string][]string{}}
	for _, d := range domains {
		r.MX[d] = []*net.MX{{Host: "mx." + d + ".", Pref: 10}}
		r.TXT[d] = []string{"v=spf1 -all"}
	}
	return r
}

// TestGoldenReports compares the whole report for each synthetic sample with a
// saved copy, so a change that shifts a score or verdict can't pass unnoticed.
func TestGoldenReports(t *testing.T) {
	deps := analyze.Deps{
		TrustedAuthserv: trusted, // defined in samples_test.go
		// Every From and Reply-To domain in samples/synthetic/. A new sample's
		// domain must be added, or its golden will show NXDOMAIN.
		Resolver: healthyDNS(
			"example.com", "example.org", "gmail.com", "northwind-supply.com",
			"account-alerts-center.net", "billing-notices.example.org",
			"doc-share.example.org", "helpdesk.example.org", "hr-forms.example.org",
			"payment-alerts.example.org", "secure-notices.example.org",
			"vendor-invoices.example.org",
		),
		DNSTimeout: time.Second,
	}

	files, err := filepath.Glob(filepath.Join(samplesDir, "*.eml"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no samples in %s (err=%v)", samplesDir, err)
	}
	for _, file := range files {
		name := strings.TrimSuffix(filepath.Base(file), ".eml")
		t.Run(name, func(t *testing.T) {
			raw, err := os.ReadFile(file)
			if err != nil {
				t.Fatalf("read sample: %v", err)
			}
			report, err := analyze.Run(context.Background(), raw, deps)
			if err != nil {
				t.Fatalf("Run: %v", err)
			}
			// The only field that changes between runs. job_id, filename and
			// worker_id are already empty: the worker sets them, not Run.
			report.AnalyzedAt = nil

			got := goldenJSON(t, report)
			path := filepath.Join("testdata", "golden", name+".json")

			if *update {
				if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, got, 0o644); err != nil {
					t.Fatal(err)
				}
				return
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("read golden (new sample? run with -update): %v", err)
			}
			if !bytes.Equal(got, want) {
				t.Errorf("report differs from %s\n got:\n%s\nwant:\n%s", path, got, want)
			}
		})
	}
}

// goldenJSON renders a report as stable, readable JSON. protojson varies its
// whitespace on purpose, so json.Indent normalizes it.
func goldenJSON(t *testing.T, m proto.Message) []byte {
	t.Helper()
	// EmitUnpopulated keeps "score": 0 visible instead of dropping the field.
	b, err := protojson.MarshalOptions{UseProtoNames: true, EmitUnpopulated: true}.Marshal(m)
	if err != nil {
		t.Fatalf("protojson: %v", err)
	}
	var buf bytes.Buffer
	if err := json.Indent(&buf, b, "", "  "); err != nil {
		t.Fatalf("indent: %v", err)
	}
	buf.WriteByte('\n')
	return buf.Bytes()
}
