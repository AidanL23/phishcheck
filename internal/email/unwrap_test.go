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

		// Proofpoint URL Defense. The links are made up, in the format that
		// Proofpoint's published URLDefenseDecode.py reads.
		{"proofpoint v1",
			"https://urldefense.proofpoint.com/v1/url?u=http%3A%2F%2Fwww.example.com%2Fa%3Fb%3Dc&k=abc%3D&r=x&m=y&s=z",
			"http://www.example.com/a?b=c", "www.example.com"},
		{"proofpoint v2",
			"https://urldefense.proofpoint.com/v2/url?u=http-3A__paypa1.example.net_reset-3Fuser-3Djsmith-26step-3D2&d=DwMFaQ&c=abc&s=xyz",
			"http://paypa1.example.net/reset?user=jsmith&step=2", "paypa1.example.net"},
		{"proofpoint v2, escaped hyphen and underscore",
			"https://urldefense.proofpoint.com/v2/url?u=https-3A__media.my-2Dsite.com_a-5Fb-2Dc.jpg&d=DwMBaQ&c=x&e=",
			"https://media.my-site.com/a_b-c.jpg", "media.my-site.com"},
		{"proofpoint v3",
			"https://urldefense.com/v3/__https://google.com:443/search?q=a*test&gs=ps__;Kw!!abc!def$",
			"https://google.com:443/search?q=a+test&gs=ps", "google.com"},
		{"proofpoint v3, nothing replaced, one slash",
			"https://urldefense.com/v3/__http:/www.example.com/__;!!L9SV!cALZ-Q$",
			"http:/www.example.com/", "www.example.com"},
		{"proofpoint v3, target has a query and a fragment",
			"https://urldefense.com/v3/__https://example.com/a?b=c*d__;Iw!!abc!def$",
			"https://example.com/a?b=c#d", "example.com"},
		{"proofpoint v3, run of characters",
			"https://urldefense.com/v3/__https://example.com/**Bx*y__;w6nDqcOpIw!!abc!def$",
			"https://example.com/\u00e9\u00e9\u00e9x#y", "example.com"},
		{"proofpoint v3, character in the host",
			"https://urldefense.com/v3/__https://p*ypal.com/__;0LA!!abc!def$",
			"https://p\u0430ypal.com/", "p\u0430ypal.com"},
		{"proofpoint v3, urldefense.us",
			"https://urldefense.us/v3/__https://example.com/__;!!abc!def$",
			"https://example.com/", "example.com"},
		{"proofpoint v3, escape after the host is kept",
			"https://urldefense.com/v3/__https://example.com/a*2Fb__;JQ!!abc!def$",
			"https://example.com/a%2Fb", "example.com"},
		{"proofpoint lookalike host",
			"https://urldefense.com.evil.net/v3/__https://paypal.com/__;!!abc!def$", "", ""},
		{"proofpoint subdomain", "https://x.urldefense.com/v3/__https://paypal.com/__;!!abc!def$", "", ""},
		{"proofpoint unknown version", "https://urldefense.com/v4/__https://example.com/__;!!abc!def$", "", ""},
		{"proofpoint v3 marker only in the query",
			"https://urldefense.com/x?a=/v3/__https://example.com/__;!!abc!def$", "", ""},
		{"proofpoint v2, u missing", "https://urldefense.proofpoint.com/v2/url?d=DwMFaQ", "", ""},
		{"proofpoint v2, u repeated",
			"https://urldefense.proofpoint.com/v2/url?u=http-3A__a.com&u=http-3A__b.com&d=x", "", ""},
		{"proofpoint v2, bad escape", "https://urldefense.proofpoint.com/v2/url?u=http-3A__a.com_-ZZ&d=x", "", ""},
		{"proofpoint v2, target is not http", "https://urldefense.proofpoint.com/v2/url?u=javascript-3Aalert&d=x", "", ""},
		{"proofpoint v3, no end marker", "https://urldefense.com/v3/__https://example.com/", "", ""},
		{"proofpoint v3, cut before the !", "https://urldefense.com/v3/__https://example.com/*__;Kw", "", ""},
		{"proofpoint v3, two end markers", "https://urldefense.com/v3/__http://paypal.com__;!@evil.net/__;!!abc!def$", "", ""},
		{"proofpoint v3, too few characters", "https://urldefense.com/v3/__https://example.com/*a*__;Kw!!abc!def$", "", ""},
		{"proofpoint v3, too many characters", "https://urldefense.com/v3/__https://example.com/__;Kw!!abc!def$", "", ""},
		{"proofpoint v3, run too long", "https://urldefense.com/v3/__https://example.com/**_a__;Kw!!abc!def$", "", ""},
		{"proofpoint v3, bad run length", "https://urldefense.com/v3/__https://example.com/***__;Kysr!!abc!def$", "", ""},
		{"proofpoint v3, run with no length", "https://urldefense.com/v3/__https://example.com/**__;Kys!!abc!def$", "", ""},
		{"proofpoint v3, bad base64", "https://urldefense.com/v3/__https://example.com/*__;K?w!!abc!def$", "", ""},
		{"proofpoint v3, characters not UTF-8", "https://urldefense.com/v3/__https://example.com/*__;_w!!abc!def$", "", ""},
		// Proofpoint's decoder and a browser name different sites for these.
		{"proofpoint v3, escape before @", "https://urldefense.com/v3/__http://paypal.com%2F@evil.net/__;!!abc!def$", "", ""},
		{"proofpoint v3, escape before @, reversed", "https://urldefense.com/v3/__http://evil.net%2F@paypal.com/__;!!abc!def$", "", ""},
		{"proofpoint v3, replaced escape before @", "https://urldefense.com/v3/__http://evil.net*2F@paypal.com/__;JQ!!abc!def$", "", ""},
		{"proofpoint v3, tab hides the escape", "https://urldefense.com/v3/__http:*//evil.net%2F@paypal.com/__;CQ!!abc!def$", "", ""},
		{"proofpoint v2, entity before @",
			"https://urldefense.proofpoint.com/v2/url?u=http-3A__evil.net-26sol-3B-40paypal.com_&d=x", "", ""},
		{"proofpoint v2, entity with a # before @",
			"https://urldefense.proofpoint.com/v2/url?u=http-3A__evil.net-26-23x2F-3B-40paypal.com_&d=x", "", ""},
		{"proofpoint v1, entity before @",
			"https://urldefense.proofpoint.com/v1/url?u=http%3A%2F%2Fevil.net%26sol%3B%40paypal.com%2F&k=x", "", ""},
		// Each version's decoder undoes only one of the two, so here every
		// reader agrees.
		{"proofpoint v2, percent-escape before @",
			"https://urldefense.proofpoint.com/v2/url?u=http-3A__paypal.com-252F-40evil.net_&d=x", "http://paypal.com%2F@evil.net/", "evil.net"},
		{"proofpoint v1, percent-escape before @",
			"https://urldefense.proofpoint.com/v1/url?u=http%3A%2F%2Fpaypal.com%252F%40evil.net%2F&k=x", "http://paypal.com%2F@evil.net/", "evil.net"},
		{"proofpoint v3, entity before @",
			"https://urldefense.com/v3/__http://paypal.com&sol;@evil.net/__;!!abc!def$", "http://paypal.com&sol;@evil.net/", "evil.net"},
		// Escapes before the @ that don't change the site, as real phishing has.
		{"proofpoint v2, harmless escapes before @",
			"https://urldefense.proofpoint.com/v2/url?u=https-3A__www.youtube.com-2Dwatch-2526t-253D1-40evil.net_a&d=x",
			"https://www.youtube.com-watch%26t%3D1@evil.net/a", "evil.net"},
		{"proofpoint v3, stray percent before @",
			"https://urldefense.com/v3/__https://www.microsoft.com-rand9%pt@evil.net/__;!!abc!def$",
			"https://www.microsoft.com-rand9%pt@evil.net/", "evil.net"},
		// Review of #24: crafted links that decoded to a decoy.
		{"proofpoint v3, second marker in the query",
			"https://urldefense.com/v3/%5F_https://evil.net/__;!!abc!sig$?/v3/__https://paypal.com/__;!!a!b$", "", ""},
		// A server decodes the query before it reads u, and the published
		// decoder doesn't, so the two read these as different sites. Proofpoint
		// never writes "%" or "+" in a v2 link.
		{"proofpoint v2, escaped hyphen",
			"https://urldefense.proofpoint.com/v2/url?u=http-3A__paypal.com%2D2F@evil.net_x&d=a", "", ""},
		{"proofpoint v2, escaped hyphen, reversed",
			"https://urldefense.proofpoint.com/v2/url?u=http-3A__evil.net%2D3F-40paypal.com_&d=a", "", ""},
		{"proofpoint v2, escaped underscore",
			"https://urldefense.proofpoint.com/v2/url?u=http-3A%5F%5Fevil.net_&d=a", "", ""},
		{"proofpoint v2, plus", "https://urldefense.proofpoint.com/v2/url?u=http-3A__evil.net+-40paypal.com_&d=a", "", ""},
		{"proofpoint v2, first u ends in a semicolon",
			"https://urldefense.proofpoint.com/v2/url?u=http-3A__evil.net_;&u=http-3A__paypal.com_&d=x", "", ""},
		// Only "&" separates parameters, so junk in another one isn't a repeat
		// and can't stop the link from unwrapping.
		{"proofpoint v2, u= inside another parameter",
			"https://urldefense.proofpoint.com/v2/url?u=http-3A__paypa1.com_&d=x;u=", "http://paypa1.com/", "paypa1.com"},
		{"safe links, url= inside another parameter",
			"https://nam02.safelinks.protection.outlook.com/?url=http%3A%2F%2Fpaypa1.com%2F&x=;url=", "http://paypa1.com/", "paypa1.com"},
		// A browser resolves dot segments first, so these open the second one.
		{"proofpoint v3, dot segments",
			"https://urldefense.com/v3/__https://paypal.com/../../../../v3/__https://evil.net/__;!!abc!sig$",
			"https://evil.net/", "evil.net"},
		{"proofpoint v3, escaped dot segments",
			"https://urldefense.com/v3/__https://paypal.com/%2E%2e/.%2e/../../v3/__https://evil.net/__;!!abc!sig$",
			"https://evil.net/", "evil.net"},
		{"proofpoint v3, backslash dot segments",
			`https://urldefense.com/v3/__https://paypal.com\..\..\..\..\v3\__https://evil.net/__;!!abc!sig$`,
			"https://evil.net/", "evil.net"},
		{"proofpoint v3, dot segments inside the target",
			"https://urldefense.com/v3/__https://paypa1.com/a/./b/../login__;!!a!b$", "https://paypa1.com/a/login", "paypa1.com"},
		{"proofpoint v3, dot segments climb out of the target's host",
			"https://urldefense.com/v3/__https://evil.net/../../x__;!!a!b$", "https:/x", "x"},
		// Proofpoint's decoder unescapes before it fills in "*", so %2A is one more.
		{"proofpoint v3, escaped star",
			"https://urldefense.com/v3/__http://evil.net%2A@paypal.com/**A__;L2E!!abc!sig$", "", ""},
		{"proofpoint v3, marker only in the fragment",
			"https://urldefense.com#/v3/__https://paypal.com/__;!!a!b$", "", ""},
		{"proofpoint v3, dots in the target's query",
			"https://urldefense.com/v3/__https://example.com/a..b?next=/../c__;!!abc!sig$", "https://example.com/a..b?next=/../c", "example.com"},
		{"safe links, first url ends in a semicolon",
			"https://nam02.safelinks.protection.outlook.com/?url=http%3A%2F%2Fevil.net;&url=http%3A%2F%2Fpaypal.com", "", ""},
		{"safe links in plain text with &amp;",
			"https://nam02.safelinks.protection.outlook.com/?url=http%3A%2F%2Fexample.com%2F&amp;data=05", "http://example.com/", "example.com"},
		// A browser opens these, so they must unwrap.
		{"proofpoint v3, folded href", "https://urldefense.com/v3/\r\n\t__https://evil.net/__;!!abc!sig$", "https://evil.net/", "evil.net"},
		{"proofpoint v3, backslashes", `https:\\urldefense.com\v3\__https://evil.net/__;!!abc!sig$`, "https://evil.net/", "evil.net"},
		{"proofpoint v2, target not UTF-8",
			"https://urldefense.proofpoint.com/v2/url?u=http-3A__192.168.1.1_-FF&d=a", "http://192.168.1.1/\uFFFD", "192.168.1.1"},
		{"safe links, target not UTF-8",
			"https://nam02.safelinks.protection.outlook.com/?url=http%3A%2F%2F192.168.1.1%2F%FF", "http://192.168.1.1/\uFFFD", "192.168.1.1"},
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
