package email

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"unicode/utf8"
)

// FuzzParse checks two things on every mutated input:
// Parse never panics, and every returned string is valid UTF-8,
// since proto.Marshal rejects invalid UTF-8 in string fields.
func FuzzParse(f *testing.F) {
	// Seed with the synthetic samples only. Crashing inputs get saved to
	// testdata/ and committed, so real phishing mail must never be a seed.
	paths, err := filepath.Glob(filepath.Join("..", "..", "samples", "synthetic", "*.eml"))
	if err != nil {
		f.Fatal(err)
	}
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}

	// Raw 8-bit bytes in the fields with no UTF-8 guard yet.
	f.Add([]byte("From: a@b.com\r\nSubject: \xc3\x28 invoice\r\n" +
		"Authentication-Results: mx.\xff.com; spf=fail\r\n\r\nbody \xff"))
	// Missing authserv-id: the addParseError path.
	f.Add([]byte("Authentication-Results: ; spf=pass\r\n\r\n"))

	f.Fuzz(func(t *testing.T, raw []byte) {
		m, err := Parse(raw, Options{TrustedAuthserv: "mx.example.com"})
		if err != nil {
			return // unreadable MIME may return an error; only a panic is a bug
		}
		var fields []fieldValue
		walkStrings(reflect.ValueOf(m).Elem(), "", &fields)
		for _, fv := range fields {
			if !utf8.ValidString(fv.value) {
				t.Errorf("%s is invalid UTF-8: %q", fv.name, fv.value)
			}
		}
	})
}

type fieldValue struct{ name, value string }

// walkStrings collects every exported string reachable from v with its path,
// e.g. "Received[2].Raw". It uses reflect rather than Message.stringFields so
// the fuzz check doesn't rely on the same list Parse uses to clean strings;
// a field missing from that list still gets checked here.
func walkStrings(v reflect.Value, path string, out *[]fieldValue) {
	switch v.Kind() {
	case reflect.String:
		*out = append(*out, fieldValue{path, v.String()})
	case reflect.Ptr:
		if !v.IsNil() {
			walkStrings(v.Elem(), path, out)
		}
	case reflect.Slice: // []byte elements are uint8, so they fall through harmlessly
		for i := 0; i < v.Len(); i++ {
			walkStrings(v.Index(i), fmt.Sprintf("%s[%d]", path, i), out)
		}
	case reflect.Struct:
		t := v.Type()
		for i := 0; i < v.NumField(); i++ {
			f := t.Field(i)
			if !f.IsExported() {
				continue
			}
			p := f.Name
			if path != "" {
				p = path + "." + f.Name
			}
			walkStrings(v.Field(i), p, out)
		}
	}
}
