package email

import "strings"

// Click-time gateways rewrite every link in a message so the click passes
// through the vendor first, and keep the original destination in one query
// parameter. Unwrap reads that destination back, so a rule can compare against
// where the click ends up instead of the gateway's own domain.
//
// Only the hosts below are unwrapped. Proofpoint urldefense encodes the URL its
// own way and is left for an issue.

// gatewayParam returns the query parameter that holds the original URL, for a
// host that is a known gateway. The match is exact, or a dot boundary for the
// regional Safe Links hosts, so safelinks.protection.outlook.com.evil.net and
// evilsafelinks.protection.outlook.com are not gateways.
func gatewayParam(host string) (param string, ok bool) {
	switch {
	case host == "clicktime.symantec.com":
		return "u", true // Symantec ClickTime
	case host == "safelinks.protection.outlook.com",
		strings.HasSuffix(host, ".safelinks.protection.outlook.com"):
		return "url", true // Outlook Safe Links, e.g. nam02.safelinks...
	}
	return "", false
}

// Unwrap returns where a Safe Links or ClickTime link leads: target is the
// original URL and host its hostname, spelled as Link.Host spells it.
//
// ok is false for any other URL, and also when a gateway link has no usable
// target (parameter missing or repeated, target not http(s), no host). Callers
// then use the href as written, so a malformed wrapper is never trusted. It
// unwraps one level and never fetches anything.
func Unwrap(href string) (target, host string, ok bool) {
	u, err := ParseURL(href)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return "", "", false
	}
	param, isGateway := gatewayParam(hostOf(u))
	if !isGateway {
		return "", "", false
	}
	// Exactly one value. With two, we can't know which one the gateway follows.
	values := u.Query()[param]
	if len(values) != 1 {
		return "", "", false
	}
	target = values[0]
	t, err := ParseURL(target)
	if err != nil || (t.Scheme != "http" && t.Scheme != "https") || hostOf(t) == "" {
		return "", "", false
	}
	return target, hostOf(t), true
}
