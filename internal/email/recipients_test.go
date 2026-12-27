package email_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/AidanL23/phishcheck/internal/email"
)

func TestParseRecipients(t *testing.T) {
	var many []string
	for i := range 70 {
		many = append(many, fmt.Sprintf("u%d@example.com", i))
	}
	for _, tt := range []struct {
		name, headers string
		want          []string
	}{
		{"none", "From: a@acme.com\r\n", nil},
		{"To and Cc, each once, lowercased", "To: Bob <Bob@Example.com>, ann@example.com\r\nCc: bob@example.com, c@example.net\r\n",
			[]string{"bob@example.com", "ann@example.com", "c@example.net"}},
		{"undisclosed", "To: undisclosed-recipients:;\r\n", nil},
		{"group", "To: Friends:bob@example.com,ann@example.com;\r\n", []string{"bob@example.com", "ann@example.com"}},
		{"broken", "To: \"Bob <bob@example.com\r\n", []string{"bob@example.com"}},
		{"encoded", "To: =?utf-8?Q?bob=40example.com?=\r\n", []string{"bob@example.com"}},
		{"quoted local part", "To: \"bob.lee.\"@docomo.ne.jp\r\n", []string{"bob.lee.@docomo.ne.jp"}},
		{"space before the @", "To: bob @example.com\r\n", []string{"bob@example.com"}},
		{"not one in a name", "To: \"eve@evil.net\" <bob@example.com>\r\n", []string{"bob@example.com"}},
		{"not one in a name, in a broken list", "To: \"eve@evil.net\" <bob@example.com>, <<\r\n", []string{"bob@example.com"}},
		{"only the first 50", "To: " + strings.Join(many, ", ") + "\r\n", many[:50]},
	} {
		t.Run(tt.name, func(t *testing.T) {
			m, err := email.Parse([]byte(tt.headers+"\r\nhi\r\n"), email.Options{})
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(m.Recipients, tt.want) {
				t.Errorf("got %q, want %q", m.Recipients, tt.want)
			}
		})
	}
	// A list as long as a mail can be, all of one address.
	start := time.Now()
	if _, err := email.Parse([]byte("To: "+strings.Repeat("a@b.example,\r\n ", 1<<20)+"c@b.example\r\n\r\nhi\r\n"), email.Options{}); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 15*time.Second { // loose, for CI with -race
		t.Errorf("a 15 MB list took %v", d)
	}
}
