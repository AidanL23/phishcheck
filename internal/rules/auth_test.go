package rules

import (
	"testing"

	pb "github.com/AidanL23/phishcheck/gen/go/phishcheck/v1"
	"github.com/AidanL23/phishcheck/internal/email"
)

// TestSenderUnverified: the rule needs the trusted server to say that nothing
// backs up the From domain (#69). Each quiet row takes away one condition.
func TestSenderUnverified(t *testing.T) {
	const none = pb.Severity_SEVERITY_UNSPECIFIED // no finding
	const nothing = "mx.example.com 1; spf=none (sender IP is 192.0.2.1) smtp.mailfrom=shop.example; dkim=none (message not signed) header.d=none;dmarc=none action=none header.from=acme.com"
	for _, tt := range []struct {
		name, from string
		headers    []string
		want       pb.Severity
	}{
		{"nothing backs it up", "a@acme.com", []string{nothing}, medium},
		{"SPF failed", "a@acme.com", []string{"mx.example.com; spf=fail smtp.mailfrom=acme.com; dkim=none; dmarc=none header.from=acme.com"}, medium},
		{"SPF passed for another domain", "a@acme.com", []string{"mx.example.com; spf=pass smtp.mailfrom=other.org; dkim=none; dmarc=none"}, medium},
		{"the domain only in a quoted envelope sender", "a@acme.com", []string{`mx.example.com; spf=pass smtp.mailfrom="x@acme.com y"@evil.net; dkim=none; dmarc=none`}, medium},
		{"DKIM of the domain failed", "a@acme.com", []string{"mx.example.com; spf=none smtp.mailfrom=acme.com; dkim=fail header.d=acme.com; dmarc=none"}, medium},
		{"another domain's DKIM passed", "a@acme.com", []string{"mx.example.com; spf=pass smtp.mailfrom=mailer.net; dkim=pass header.d=mailer.net; dmarc=none"}, low},
		{"another domain's DKIM could not be checked", "a@acme.com", []string{"mx.example.com; spf=none; dkim=temperror header.d=evil.net; dmarc=none"}, medium},
		{"encoded header", "a@acme.com", []string{"=?utf-8?Q?mx.example.com;_spf=3Dnone;_dkim=3Dnone;_dmarc=3Dnone?="}, medium},

		{"SPF passed for its subdomain", "a@acme.com", []string{"mx.example.com; spf=pass smtp.mailfrom=bounce.acme.com; dkim=none; dmarc=none"}, none},
		{"its DKIM passed, among others", "a@news.acme.com", []string{"mx.example.com; spf=none; dkim=pass header.d=mailer.net; dkim=pass header.d=acme.com; dmarc=none"}, none},
		{"its DKIM passed, in the other spelling", "a@b\u00fccher.de", []string{"mx.example.com; spf=none; dkim=pass header.d=xn--bcher-kva.de; dmarc=none"}, none},
		{"no SPF result, as inside one organization", "a@acme.com", []string{"mx.example.com 1; dkim=none (message not signed) header.d=none;dmarc=none action=none header.from=acme.com;"}, none},
		{"DMARC passed", "a@acme.com", []string{"mx.example.com; spf=none; dkim=none; dmarc=pass header.from=acme.com"}, none},
		{"DMARC bestguesspass", "a@acme.com", []string{"mx.example.com; spf=none; dkim=none; dmarc=bestguesspass"}, none},
		{"DMARC failed, which has its own rule", "a@acme.com", []string{"mx.example.com; spf=none; dkim=none; dmarc=fail"}, none},
		{"no DMARC result, as Gmail writes it", "a@acme.com", []string{"mx.example.com; spf=none smtp.mailfrom=acme.com"}, none},
		{"SPF could not be checked", "a@acme.com", []string{"mx.example.com; spf=temperror smtp.mailfrom=acme.com; dkim=none; dmarc=none"}, none},
		{"DKIM could not be checked", "a@acme.com", []string{"mx.example.com; spf=none smtp.mailfrom=acme.com; dkim=temperror header.d=acme.com; dmarc=none"}, none},
		{"its DKIM could not be checked, another's failed", "a@acme.com", []string{"mx.example.com; spf=none; dkim=fail header.d=mailer.net; dkim=temperror header.d=acme.com; dmarc=none"}, none},
		{"its SPF could not be checked, another's DKIM passed", "a@acme.com", []string{"mx.example.com; spf=temperror smtp.mailfrom=acme.com; dkim=pass header.d=mailer.net; dmarc=none"}, none},
		{"a check that could not be made names no domain", "a@acme.com", []string{"mx.example.com; spf=none; dkim=temperror; dmarc=none"}, none},
		{"DKIM results in a header of their own", "a@acme.com", []string{"mx.example.com; spf=none smtp.mailfrom=acme.com; dmarc=none", "mx.example.com; dkim=pass header.d=acme.com"}, none},
		{"DKIM passed for a domain it doesn't name", "a@acme.com", []string{"mx.example.com; spf=none; dkim=pass; dmarc=none"}, none},
		{"SPF passed for a domain it doesn't name", "a@acme.com", []string{"mx.example.com; spf=pass (domain of a@acme.com designates 192.0.2.1) smtp.helo=mail.host.net; dkim=none; dmarc=none"}, none},
		{"untrusted header", "a@acme.com", []string{"mx.evil.net; spf=none; dkim=none; dmarc=none"}, none},
		{"no header", "a@acme.com", nil, none},
		{"sender with no top-level domain", "copier@printers", []string{nothing}, none},
		{"address that can't be read", "Copier <x y>", []string{nothing}, none},

		{"below an untrusted header", "a@acme.com", []string{"mx.evil.net; spf=pass smtp.mailfrom=acme.com; dmarc=pass", nothing}, medium},
		// Only the topmost trusted header is the receiving server's for sure.
		{"below a trusted pass", "a@acme.com", []string{"mx.example.com; spf=pass smtp.mailfrom=acme.com; dmarc=pass header.from=acme.com", nothing}, none},
		{"above a trusted pass", "a@acme.com", []string{nothing, "mx.example.com; spf=pass smtp.mailfrom=acme.com; dkim=pass header.d=acme.com; dmarc=pass"}, medium},
	} {
		t.Run(tt.name, func(t *testing.T) {
			raw := ""
			for _, h := range tt.headers {
				raw += "Authentication-Results: " + h + "\r\n"
			}
			m, err := email.Parse([]byte(raw+"From: "+tt.from+"\r\n\r\nhi\r\n"), email.Options{TrustedAuthserv: "mx.example.com"})
			if err != nil {
				t.Fatal(err)
			}
			got := check(authSenderUnverified{}, m)
			if tt.want == none {
				if len(got) != 0 {
					t.Errorf("got %+v, want none", got)
				}
				return
			}
			if len(got) != 1 || got[0].Severity != tt.want {
				t.Errorf("got %+v, want one finding of severity %v", got, tt.want)
			}
		})
	}
}
