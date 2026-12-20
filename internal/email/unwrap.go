package email

import (
	"encoding/base64"
	"encoding/hex"
	"html"
	"net/url"
	"strings"
	"unicode/utf8"
)

// Click-time gateways rewrite every link in a message so the click passes
// through the vendor first, and keep the original destination inside the new
// link. Unwrap reads that destination back, so a rule can compare against
// where the click ends up instead of the gateway's own domain.
//
// Only the hosts below are unwrapped.

// gatewayTarget returns the original URL held in a link to a known gateway.
// The host match is exact, or a dot boundary for the regional Safe Links
// hosts, so safelinks.protection.outlook.com.evil.net and
// evilsafelinks.protection.outlook.com are not gateways.
func gatewayTarget(u *url.URL, href string) (target string, ok bool) {
	switch host := hostOf(u); {
	case host == "clicktime.symantec.com":
		return queryTarget(u, "u") // Symantec ClickTime
	case host == "safelinks.protection.outlook.com",
		strings.HasSuffix(host, ".safelinks.protection.outlook.com"):
		return queryTarget(u, "url") // Outlook Safe Links, e.g. nam02.safelinks...
	case host == "urldefense.proofpoint.com", host == "urldefense.com", host == "urldefense.us":
		return proofpointTarget(u, href)
	}
	return "", false
}

// queryTarget is the decoded value of a parameter that onlyParam accepts.
func queryTarget(u *url.URL, name string) (string, bool) {
	raw, ok := onlyParam(u, name)
	if !ok {
		return "", false
	}
	target, err := url.QueryUnescape(raw)
	return target, err == nil
}

// onlyParam returns the value, still escaped, of a query parameter that
// appears exactly once. With two, we can't know which one the gateway follows.
// Nor with a ";" in the value, where some servers end it. u.Query() silently
// drops such a value, so a decoy after it would be the only one counted.
func onlyParam(u *url.URL, name string) (raw string, ok bool) {
	for part := range strings.SplitSeq(u.RawQuery, "&") {
		key, value, _ := strings.Cut(part, "=")
		if k, err := url.QueryUnescape(key); err != nil || k != name {
			continue
		}
		if ok || strings.Contains(value, ";") {
			return "", false
		}
		raw, ok = value, true
	}
	return raw, ok
}

// v2Escapes undoes Proofpoint v2's spelling of a percent-encoded URL.
var v2Escapes = strings.NewReplacer("-", "%", "_", "/")

// proofpointTarget decodes a Proofpoint URL Defense link. The format is the
// one Proofpoint's published URLDefenseDecode.py reads:
//
//	v1  /v1/url?u=http%3A%2F%2Fexample.com%2Fa&k=...
//	v2  /v2/url?u=http-3A__example.com_a&d=...
//	v3  /v3/__http://example.com/a*b__;Kw!!...   (see decodeV3)
func proofpointTarget(u *url.URL, href string) (string, bool) {
	switch u.Path {
	case "/v1/url":
		target, ok := queryTarget(u, "u")
		return target, ok && oneSite(target, html.UnescapeString)
	case "/v2/url":
		raw, ok := onlyParam(u, "u")
		// Proofpoint writes every escape with "-". A "%" or "+" is read one way
		// by the published decoder, which swaps "-" first, and another by a
		// server, which unescapes the query first.
		if !ok || strings.ContainsAny(raw, "%+") {
			return "", false
		}
		target, err := url.PathUnescape(v2Escapes.Replace(raw))
		return target, err == nil && oneSite(target, html.UnescapeString)
	}
	// v3 is read from href, since the target's own "?" and "#" split u. The
	// marker must start the path as the browser sends it: later on, it could
	// be a decoy.
	site, path := splitAuthority(href)
	wrapped, ok := strings.CutPrefix(resolveDots(path), "/v3/__")
	if !ok || strings.Contains(site, "#") {
		return "", false
	}
	target, ok := decodeV3(wrapped)
	return target, ok && oneSite(target, unescapeValid)
}

// resolveDots resolves the "." and ".." segments in path, up to its "?" or
// "#", as a browser does before it sends the request (RFC 3986 section 5.2.4).
// Browsers also read %2E as a dot there.
func resolveDots(path string) string {
	end := strings.IndexAny(path, "?#")
	if end < 0 {
		end = len(path)
	}
	segments := strings.Split(path[:end], "/")[1:] // path starts with "/"
	var out []string
	for i, segment := range segments {
		last := i == len(segments)-1
		dots := ""
		if len(segment) <= len("%2e%2e") {
			dots = strings.ReplaceAll(strings.ToLower(segment), "%2e", ".")
		}
		switch dots {
		case "..":
			if len(out) > 0 {
				out = out[:len(out)-1]
			}
			fallthrough
		case ".":
			if last {
				out = append(out, "") // keep the trailing "/"
			}
		default:
			out = append(out, segment)
		}
	}
	return "/" + strings.Join(out, "/") + path[end:]
}

// splitAuthority splits an http URL, cleaned as a browser does, after the
// part that names the site.
func splitAuthority(href string) (site, rest string) {
	href, scheme, _ := cleanHref(href)
	after := strings.TrimLeft(href[len(scheme):], "/")
	end := strings.IndexAny(after, "/?")
	if end < 0 {
		end = len(after)
	}
	return scheme + "//" + after[:end], after[end:]
}

// v3RunLengths is the alphabet that spells a run's length: A is 2, B is 3.
const v3RunLengths = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

// decodeV3 decodes "<target>__;<characters>!...". The target is readable, but
// each special character in it is a "*", and each run of them is "**" and a
// length letter. The characters themselves follow in base64, in order. Every
// one must be used, or the link was altered and isn't decoded.
func decodeV3(wrapped string) (string, bool) {
	text, rest, ok := strings.Cut(wrapped, "__;")
	// A second "__;" leaves it unclear where the target ends. Proofpoint's
	// decoder unescapes before it fills in each "*", so %2A would be one more.
	if !ok || strings.Contains(rest, "__;") || strings.Contains(strings.ToLower(text), "%2a") {
		return "", false
	}
	encoded, _, ok := strings.Cut(rest, "!")
	if !ok {
		return "", false
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(encoded, "="))
	if err != nil || !utf8.Valid(raw) {
		return "", false
	}

	var b strings.Builder
	for {
		before, after, found := strings.Cut(text, "*")
		b.WriteString(before)
		if !found {
			return b.String(), len(raw) == 0
		}
		text = after
		run := 1
		if strings.HasPrefix(text, "*") {
			if len(text) < 2 {
				return "", false
			}
			i := strings.IndexByte(v3RunLengths, text[1])
			if i < 0 {
				return "", false
			}
			run, text = i+2, text[2:]
		}
		for range run {
			if len(raw) == 0 {
				return "", false
			}
			_, size := utf8.DecodeRune(raw)
			b.Write(raw[:size])
			raw = raw[size:]
		}
	}
}

// oneSite reports whether target names the same site to a browser and to
// Proofpoint's decoder, which also applies undo to the whole URL: it unescapes
// HTML entities in v1 and v2, and percent-escapes in v3. In a v3 link,
// http://paypal.com%2F@evil.net/ is evil.net to the first and paypal.com to
// the second, and trusting either could hide the other, so such a link isn't
// unwrapped.
func oneSite(target string, undo func(string) string) bool {
	// Only this part matters, and a target can be megabytes. It isn't cut at
	// "#", which an entity such as &#x2F; holds.
	site, _ := splitAuthority(target)
	if !strings.ContainsAny(site, "%&") {
		return true // nothing to undo
	}
	host := func(s string) string {
		u, err := ParseURL(s)
		if err != nil {
			return ""
		}
		return hostOf(u)
	}
	h := host(site)
	return h != "" && h == host(undo(site))
}

// unescapeValid undoes every valid percent-escape and keeps the rest.
func unescapeValid(s string) string {
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if isEscape(s[i:]) {
			b, _ = hex.AppendDecode(b, []byte(s[i+1:i+3])) // isEscape checked the digits
			i += 2
			continue
		}
		b = append(b, s[i])
	}
	return string(b)
}

// Unwrap returns where a Safe Links, ClickTime or Proofpoint link leads:
// target is the original URL and host its hostname, spelled as Link.Host
// spells it.
//
// ok is false for any other URL, and also when a gateway link has no usable
// target (missing, repeated or undecodable, not http(s), no host). Callers
// then use the href as written, so a malformed wrapper is never trusted. It
// unwraps one level and never fetches anything.
func Unwrap(href string) (target, host string, ok bool) {
	u, err := ParseURL(href)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return "", "", false
	}
	target, ok = gatewayTarget(u, href)
	if !ok {
		return "", "", false
	}
	// It goes into evidence, and a proto string must be valid UTF-8, or saving
	// the report fails.
	target = strings.ToValidUTF8(target, "\uFFFD")
	t, err := ParseURL(target)
	if err != nil || (t.Scheme != "http" && t.Scheme != "https") || hostOf(t) == "" {
		return "", "", false
	}
	return target, hostOf(t), true
}
