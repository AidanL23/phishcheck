package email

import "testing"

func TestUnwrap(t *testing.T) {
	tests := []struct {
		name       string
		href       string
		wantTarget string // "" means the link must not unwrap
		wantHost   string
	}{
		{"safe links",
			"https://nam02.safelinks.protection.outlook.com/?url=https%3A%2F%2Fwww.paypal.com%2Flogin&data=05%7C01&sdata=abc&reserved=0",
			"https://www.paypal.com/login", "www.paypal.com"},
		{"safe links: other region and upper case",
			"HTTPS://EUR01.SafeLinks.Protection.Outlook.COM/?url=http%3A%2F%2FExample.com%2Fa",
			"http://Example.com/a", "example.com"},
		{"safe links: no region label",
			"https://safelinks.protection.outlook.com/?url=https%3A%2F%2Fexample.com%2F",
			"https://example.com/", "example.com"},
		{"clicktime",
			"https://clicktime.symantec.com/15abc?u=http%3A%2F%2Fwww.pyramidci.com",
			"http://www.pyramidci.com", "www.pyramidci.com"},

		{"gateway suffix on an attacker's domain",
			"https://safelinks.protection.outlook.com.evil.net/?url=https%3A%2F%2Fpaypal.com%2F", "", ""},
		{"gateway name glued to a longer label",
			"https://evilsafelinks.protection.outlook.com/?url=https%3A%2F%2Fpaypal.com%2F", "", ""},
		{"clicktime lookalike host",
			"https://clicktime.symantec.com.evil.net/x?u=http%3A%2F%2Fpaypal.com", "", ""},
		{"not a gateway", "https://example.com/?url=https%3A%2F%2Fpaypal.com%2F", "", ""},
		{"clicktime reads u, not url",
			"https://clicktime.symantec.com/15abc?url=http%3A%2F%2Fpaypal.com", "", ""},
		{"parameter missing", "https://nam02.safelinks.protection.outlook.com/?data=05", "", ""},
		{"parameter repeated",
			"https://nam02.safelinks.protection.outlook.com/?url=https%3A%2F%2Fa.com&url=https%3A%2F%2Fb.com", "", ""},
		{"target is not http",
			"https://nam02.safelinks.protection.outlook.com/?url=javascript%3Aalert(1)", "", ""},
		{"target is mailto",
			"https://nam02.safelinks.protection.outlook.com/?url=mailto%3Aa%40b.com", "", ""},
		{"target is relative",
			"https://nam02.safelinks.protection.outlook.com/?url=%2Flogin", "", ""},
		{"target is empty", "https://nam02.safelinks.protection.outlook.com/?url=", "", ""},
		{"wrapper is not http", "ftp://nam02.safelinks.protection.outlook.com/?url=https%3A%2F%2Fa.com", "", ""},
		{"relative href", "/?url=https%3A%2F%2Fa.com", "", ""},
		{"empty", "", "", ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			target, host, ok := Unwrap(tc.href)
			if ok != (tc.wantTarget != "") || target != tc.wantTarget || host != tc.wantHost {
				t.Errorf("Unwrap(%q) = (%q, %q, %v)\nwant (%q, %q, %v)",
					tc.href, target, host, ok, tc.wantTarget, tc.wantHost, tc.wantTarget != "")
			}
		})
	}
}

// A wrapper whose target is another wrapper unwraps once and stops there.
func TestUnwrapOneLevel(t *testing.T) {
	inner := "https://clicktime.symantec.com/15abc?u=http%3A%2F%2Fexample.com"
	href := "https://nam02.safelinks.protection.outlook.com/?url=" +
		"https%3A%2F%2Fclicktime.symantec.com%2F15abc%3Fu%3Dhttp%253A%252F%252Fexample.com"
	target, host, ok := Unwrap(href)
	if !ok || target != inner || host != "clicktime.symantec.com" {
		t.Errorf("got (%q, %q, %v), want the inner ClickTime link and its host", target, host, ok)
	}
}
