package email

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestParseAuthResults(t *testing.T) {
	const trusted = "mx.example.com"
	tests := []struct {
		name    string
		in      string
		trusted string
		want    AuthResult // Raw is filled in from `in` below
	}{
		{"all three methods, trusted",
			"mx.example.com; spf=fail smtp.mailfrom=evil.net; dkim=none; dmarc=fail header.from=evil.net", trusted,
			AuthResult{AuthservID: "mx.example.com", SPF: "fail", DKIM: "none", DMARC: "fail", DMARCFrom: "evil.net", DMARCNotPass: true, DMARCFailed: true, Trusted: true}},
		// header.from goes with the dmarc result kept, so a pass is never
		// paired with the domain a failing check named, and the fail beside
		// it is kept as DMARCNotPass.
		{"header.from of the dmarc result kept",
			`mx.example.com; dmarc=fail header.from=evil.net; dmarc = pass (p=REJECT) Header.From = "Shop.Example.com"`, trusted,
			AuthResult{AuthservID: "mx.example.com", DMARC: "pass", DMARCFrom: "shop.example.com", DMARCNotPass: true, DMARCFailed: true, Trusted: true}},
		{"dmarc pass without header.from",
			"mx.example.com; dmarc=pass", trusted,
			AuthResult{AuthservID: "mx.example.com", DMARC: "pass", Trusted: true}},
		{"semicolon inside a comment does not split",
			"mx.example.com; spf=pass (example.com: domain of a@b.com; designates 1.2.3.4) smtp.mailfrom=b.com; dmarc=pass", trusted,
			AuthResult{AuthservID: "mx.example.com", SPF: "pass", DMARC: "pass", Trusted: true}},
		{"semicolon inside a quoted string does not split",
			`mx.example.com; spf=fail reason="bad; really bad"; dmarc=fail`, trusted,
			AuthResult{AuthservID: "mx.example.com", SPF: "fail", DMARC: "fail", DMARCNotPass: true, DMARCFailed: true, Trusted: true}},
		{"authserv-id version and method version are stripped",
			"mx.example.com 1; dkim/1=pass header.d=example.com", trusted,
			AuthResult{AuthservID: "mx.example.com", DKIM: "pass", Trusted: true}},
		{"spaces around equals",
			"mx.example.com; spf = softfail", trusted,
			AuthResult{AuthservID: "mx.example.com", SPF: "softfail", Trusted: true}},
		{"none means no checks ran",
			"mx.example.com; none", trusted,
			AuthResult{AuthservID: "mx.example.com", Trusted: true}},
		{"multiple DKIM signatures: pass wins",
			"mx.example.com; dkim=fail header.d=paypal.com; dkim=pass header.d=evil.net", trusted,
			AuthResult{AuthservID: "mx.example.com", DKIM: "pass", Trusted: true}},
		{"authserv-id match is case-insensitive",
			"MX.Example.COM; dmarc=pass", trusted,
			AuthResult{AuthservID: "MX.Example.COM", DMARC: "pass", Trusted: true}},
		{"forged: wrong authserv-id claiming pass is parsed but not trusted",
			"mx.attacker.net; spf=pass; dkim=pass; dmarc=pass", trusted,
			AuthResult{AuthservID: "mx.attacker.net", SPF: "pass", DKIM: "pass", DMARC: "pass"}},
		{"empty config trusts nothing",
			"mx.example.com; dmarc=pass", "",
			AuthResult{AuthservID: "mx.example.com", DMARC: "pass"}},
		// The case §3.4 calls out: an empty ID must not match an empty config.
		{"missing authserv-id with empty config is not trusted",
			"; dmarc=pass", "",
			AuthResult{DMARC: "pass"}},
		{"missing authserv-id with config set is not trusted",
			"; dmarc=pass", trusted,
			AuthResult{DMARC: "pass"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tc.want.Raw = tc.in
			if got := ParseAuthResults(tc.in, tc.trusted); got != tc.want {
				t.Errorf("\n got  %+v\n want %+v", got, tc.want)
			}
		})
	}
}

// The forged header sits on top, where a "trust the topmost header" rule would believe it.
func TestParseTrustsByAuthservIDNotPosition(t *testing.T) {
	raw := "Authentication-Results: mx.attacker.net; spf=pass; dkim=pass; dmarc=pass\r\n" +
		"Authentication-Results: mx.example.com; spf=fail; dkim=none; dmarc=fail\r\n" +
		"From: a@evil.net\r\nTo: b@example.com\r\nSubject: t\r\n" +
		"Content-Type: text/plain\r\n\r\nbody\r\n"

	msg, err := Parse([]byte(raw), Options{TrustedAuthserv: "mx.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if len(msg.AuthResults) != 2 {
		t.Fatalf("got %d auth results, want 2", len(msg.AuthResults))
	}
	if top := msg.AuthResults[0]; top.AuthservID != "mx.attacker.net" || top.Trusted {
		t.Errorf("top (forged) header: got %+v, want untrusted mx.attacker.net", top)
	}
	if real := msg.AuthResults[1]; !real.Trusted || real.DMARC != "fail" {
		t.Errorf("second (real) header: got %+v, want trusted with dmarc=fail", real)
	}
}

// encodedWords writes s as Microsoft writes a header that isn't ASCII: whole,
// in base64 encoded-words of a few characters each.
func encodedWords(s string) string {
	var words []string
	for len(s) > 0 {
		n := min(45, len(s))
		words = append(words, "=?utf-8?B?"+base64.StdEncoding.EncodeToString([]byte(s[:n]))+"?=")
		s = s[n:]
	}
	return strings.Join(words, "\r\n ")
}

// TestParseEncodedAuthResults: a header encoded from end to end is read like a
// plain one (#68), except that its pass proves nothing: a server that removes
// forged headers in its own name may not look inside an encoded one.
func TestParseEncodedAuthResults(t *testing.T) {
	const fails = "mx.example.com 1; spf=fail smtp.mailfrom=evil.net; dkim=none; dmarc=fail header.from=evil.net"
	for _, tt := range []struct {
		name, header string
		want         AuthResult // Raw is not compared
	}{
		{"encoded", encodedWords(fails),
			AuthResult{AuthservID: "mx.example.com", SPF: "fail", DKIM: "none", DMARC: "fail", DMARCFrom: "evil.net", DMARCNotPass: true, DMARCFailed: true, Encoded: true, Trusted: true}},
		{"encoded, last word in Q", encodedWords("mx.example.com; spf=softfail") + " =?utf-8?Q?;_dkim=3Dfail?=",
			AuthResult{AuthservID: "mx.example.com", SPF: "softfail", DKIM: "fail", Encoded: true, Trusted: true}},
		{"encoded, another server", encodedWords("mx.evil.net; spf=pass; dmarc=pass header.from=evil.net"),
			AuthResult{AuthservID: "mx.evil.net", SPF: "pass", DMARC: "pass", DMARCFrom: "evil.net", Encoded: true}},
		{"encoded pass is no proof", encodedWords("mx.example.com; dmarc=pass header.from=evil.net"),
			AuthResult{AuthservID: "mx.example.com", DMARC: "pass", DMARCFrom: "evil.net", Encoded: true, Trusted: true}},
		// The sender chose the text after mailfrom=, so decoding it there
		// would let the mail write its own results.
		{"encoded word inside a plain header", "mx.example.com; spf=fail smtp.mailfrom==?utf-8?Q?x;_dmarc=3Dpass_header.from=3Devil.net?=",
			AuthResult{AuthservID: "mx.example.com", SPF: "fail", Trusted: true}},
		{"plain text after encoded words", encodedWords("mx.example.com; dmarc=pass header.from=evil.net") + " x",
			AuthResult{AuthservID: "=?utf-8?B?bXguZXhhbXBsZS5jb207IGRtYXJjPXBhc3MgaGVhZGVyLmZyb209ZXZpbC5u?="}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			m, err := Parse([]byte("Authentication-Results: "+tt.header+"\r\nFrom: a@evil.net\r\n\r\nbody\r\n"), Options{TrustedAuthserv: "mx.example.com"})
			if err != nil {
				t.Fatal(err)
			}
			got := m.AuthResults[0]
			got.Raw = ""
			if got != tt.want {
				t.Errorf("\n got  %+v\n want %+v", got, tt.want)
			}
		})
	}
}
