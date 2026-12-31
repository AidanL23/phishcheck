# Known limitations in detail

The README lists the limitations most likely to matter. This page has the rest: known ways a link or sender name gets past the rules, and honest mail the rules flag.

## Phishing that gets past the rules

### Link text

- **A domain split across cells or blocks is missed unless it is a listed brand's own.** `www.irs.g</td><td>ov` and `185.220.</td><td>101.4` read as separate words, because `shipped.</div><div>UPS` and `Rated 3.</td><td>9 stars` must. For the brands PhishCheck lists, the text is also read with no gaps, so `payp</td><td>al.com` is caught. A `display:inline` style makes no difference.
- **A word in the block before a split brand hides it.** `Visit</div><div>paypal</div><div>.com` reads as `Visitpaypal.com`. A split lookalike, such as `payp</td><td>a1.com`, is judged as `a1.com`, so on a verified sender's own link it is Low instead of High. An attacker gains little from any of these splits: a button that says "Log in" names no site, so there is nothing to compare.
- **A site that looks like a file name is missed in link text.** `bank.md` or `evil.zip` reads as a file, because people share `README.md` and `backup.zip` all the time. The endings are `.zip`, `.mov`, `.cab`, `.md`, `.py`, `.sh` and `.tf`. With a `www.`, a path, a port, an `@` or `https://` it is compared, and the link's real host always is. The other way round, a file whose name has a second dot (`v1.2.zip`) or an ending like `.pl` or `.rs` still reads as a site.
- **Short IP forms are missed in link text.** A browser opens `185.220.26132`, `185.14448788` or `3118230036` as an IP address. In text, only the four-part form counts, because the others read as numbers (`3.14159`, `1.234.567`). As a link's real host, every form is caught.

### Links that aren't compared

- Only one gateway is unwrapped. A link that Outlook rewrote and Proofpoint rewrote again is judged on Outlook's domain, so the real site isn't checked, and text that names it gives `LINK_TEXT_MISMATCH`.
- A Proofpoint link is judged as written, on Proofpoint's own domain, when it can't be decoded, when a v2 link holds a `%` or `+`, which Proofpoint never writes there, or when Proofpoint's published decoder and a browser would read its target as different sites, as with `http://paypal.com%2F@evil.net/` in a v3 link.
- 1000 different links placed first push later ones past the cap.
- `<base>` and meta refresh links aren't extracted.
- A domain split across two nested links isn't compared.

### Attached emails

- Only a single attached email is analyzed, and only one level deep. Several, or one inside another, give an Info note and add no points.
- For the email that scored lower, the report leaves out the Info notes and the Received chain. Together the two can list 1000 links, and the rest are dropped without a note.
- A failed SPF, DKIM or DMARC check in the attached email counts only when your trusted server wrote it. If someone at another company forwards the sample, its header names their server and is ignored.
- Two emails that each score 15 stay `CLEAN`, because the scores aren't added.
- The report's `unchecked` line is about the email the score is from. A failed DNS lookup in the other one isn't mentioned.
- An email inside a `.zip`, a `.msg` or a `winmail.dat` isn't read. Only the `.msg` gives a note. An `.eml` beside a `.msg` is still analyzed.
- A web page saved as `.mhtml` has email headers, so it is analyzed as an email.

### Sender names

- A word is read as Latin only if it has at least one Latin letter, and all its other letters are in a short table of Cyrillic, Greek, Armenian, Cherokee and Tai Le lookalikes. So a brand name written entirely in Cyrillic lookalikes, or with a letter outside the table, isn't caught in a display name. In a link's domain, a brand spelled entirely in lookalikes is caught.
- A brand both split and ended by blank or control characters, such as `Wells`, `Far` and `go Support` joined by Hangul fillers, isn't recognized. The name still gets `DISPLAY_NAME_OBFUSCATED`.
- A brand in a name that runs several alphabets and three or more Ⓡ or Ⓜ signs together, such as `уⓇⒶсасоⓂPayPal`, can be missed.
- A brand split by one of the five byte values Windows-1252 leaves unassigned, such as `Pay` and `Pal` around U+0081, isn't caught.
- A name with broken encoding is read one way only. Mail programs differ: base64 without its padding can show as `DHLto` in one and `DHL` in another, or join two words that PhishCheck keeps apart.
- An address on a made-up TLD that starts with the sender's own domain isn't reported: `ceo@acme.corp` in the name of a sender at `acme.co`. It looks the same as `jane@x.com` with the next word stuck to it.
- An address that can't be read, such as one with a space in the middle (`x@customer support.example.com`), gets only the checks on the sender's name. If it seems to end in the named brand's own domain, as in `PayPal <x y@paypal.com>`, the brand check stays quiet too, because the brand's own mail can be broken that way.
- `URL_PUNYCODE` is only Low (5 points) for a verified sender whose own domain imitates a brand with a letter outside the lookalike table, such as the dotless `ı` in `mıcrosoft-login.com`.
- Swaps between Latin letters, such as `lNC` with a small L, aren't caught.
- A sender with no TLD gets only a Low `SENDER_DOMAIN_NO_TLD` when the mail has no link, or links only to an IP address or to the domain of every recipient shown. The sender writes To and Cc, so naming only an address on the link's own site has that effect.
- An address that starts with `/O=` is taken for a colleague's Exchange address, as Outlook saves it. In From it gives no `SENDER_ADDRESS_UNREADABLE`, and in To it counts as the reader's own company.
- A link rewritten by Mimecast or Barracuda isn't counted as leading outside the company, because its target can't be read.
- `FREE_MAILBOX_ORGANIZATION` stays quiet when a word of the name is in the address, as in `PayPal Support <paypal.help22@gmail.com>`. That is how small businesses pick theirs. The brand still gives 10 points. It also stays quiet for an internet provider's name on its own domain, such as `Vodafone Billing` at vodafone.de, because providers send bills from there.
- A sender who owns a domain with a DMARC pass can address the mail only to a made-up colleague there, with the victim in Bcc, and gets 5 points instead of 20 from `SENDER_DOMAIN_UNRELATED`.
- A link to any site with "ripple" in its name, or one letter from ripple.com, isn't compared with Ripple's, because too many honest sites have such names.

### Wording

- `PRESSURE_WORDING` and `MONEY_OFFER` know a fixed list of phrases in four languages. Other wording, other languages and text inside images pass. So does a word split by an HTML tag.
- `MONEY_OFFER` stays quiet as soon as the mail has a web link.
- `CRYPTO_LURE` knows mostly English phrases, and stays quiet when a word of the sender's name is in its domain or before the `@`, as in `Leap Wallet <leap@concret0.com>`. A sender with no name, or only a role such as "Support", also passes if the text names the sending domain, which a platform such as Zendesk adds to every mail.

### DNS and authentication

- A domain whose name servers drop queries gets only an Info note, so it avoids the DNS findings.
- `SENDER_DOMAIN_UNRELATED` is easy to avoid once known: naming the sending domain anywhere in the text, even hidden, or in any link's host or path is enough. It also stays quiet for mail without a link, free mailboxes, a sender name with no Latin letters, and an address built from a full name (`bob.lee@`). Text hidden with CSS counts as shown.
- `AUTH_SENDER_UNVERIFIED` needs a server that writes `dmarc=none`, as Microsoft does. Gmail leaves DMARC out when a domain has no policy, so the rule stays quiet there. It also stays quiet when the header has no DKIM result, which may be in another header, and for a phisher who set up SPF or DKIM on a domain of their own.
- Trusting Authentication-Results is safe only if the server named in `PHISHCHECK_TRUSTED_AUTHSERV` strips incoming headers that carry its own authserv-id (RFC 8601 §5). If it doesn't, and it writes no header of its own, an attacker can add one with that ID claiming `pass`.
- A server that writes its name in quotes, as in `"mx.example.com"; spf=pass`, can't be trusted. None of the 9,379 login headers I tune the rules on does. Removing the quotes would also trust a forged header in that form, which a server that strips its own name may miss.

## Honest mail that is flagged

- **Mail sent through a mailing service**, even with SPF, DKIM and DMARC passing. This is most of the 19 of 81 held-back legitimate emails that v0.3.0 flags. Such mail often has a Reply-To on the business's own domain (`REPLY_TO_MISMATCH`), a sending subdomain without its own SPF or MX record (`SENDER_DOMAIN_NO_SPF`, `SENDER_DOMAIN_NO_MX`, `SENDER_DOMAIN_NXDOMAIN`) and a bounce address elsewhere (`RETURN_PATH_MISMATCH`), and two of those are enough. The subdomain exception doesn't help when the service's main domain has no MX record either.
- **Link text that shows a site while the link goes through a tracker that isn't listed**, or through the sender's own second domain, gets `LINK_TEXT_MISMATCH` (25 points).
- **An honest email forwarded as an attachment** is judged without its DMARC pass, so the findings a pass removes or lowers stay. A bounce that returns the original message is judged on that message too.
- **"Ledger" is also an ordinary word.** An accounting site such as `ledger.acme-accounting.com` gets `URL_BRAND_IN_UNRELATED_DOMAIN` (10 points). A domain one letter from ledger.com or ledger.fr, such as `pledger.com`, `ledgerx.com` or `leger.fr`, gets `URL_LOOKALIKE_DOMAIN` (25 points).
- **"Correios" is Portuguese for post.** Another country's post office signing as "Correios de Cabo Verde" gets `DISPLAY_NAME_BRAND_MISMATCH` (10 points). Only Brazil's correios.com.br and Portugal's ctt.pt are listed.
- **`mercadopago.com.ve` gets `URL_LOOKALIKE_DOMAIN`**, as one letter from mercadopago.com.pe. MercadoLibre left its Venezuelan business in 2017, so it isn't listed among Mercado Pago's country sites.
- **Names that mix alphabets in one word**, such as `SMSка`, get `DISPLAY_NAME_OBFUSCATED`. Alone that scores 10, still `CLEAN`.
- **A link whose own domain is split inside a word across cells or blocks**, such as `<td>s</td><td>potify.com</td>` on a link to spotify.com, gets `LINK_TEXT_MISMATCH` (High), because it reads as potify.com. A `display:inline` style makes no difference. The text without gaps can't clear it, or `www.chase.com</div><div>.evil.net` would pass on a link to evil.net. A split at a dot, or across inline tags such as `<span>`, is fine.
- **Small honest senders with no SPF, DKIM or DMARC** get `AUTH_SENDER_UNVERIFIED` (15 points), and one more finding makes them `SUSPICIOUS`. How often that happens in real work mail isn't known: the legitimate emails I tune on have almost none. In 110 simulated emails (written by AI, not real mail) it flagged 1.
- **A small shop whose domain doesn't fit its name**, with a mail service that rewrites every link and no mention of the domain in the text, gets `SENDER_DOMAIN_UNRELATED` (20 points). That was 1 of 170 simulated honest emails (written by AI, not real mail) and none of the 166 real ones I tune on, but on the held-back mail it tipped 3 of 81 over. In one more simulated email its 5 points were the last ones needed, after a failed SPF check and a link shortener.
- **A small shop that mails from a domain unlike its name** and links to its own site and to others, such as Facebook, also gets the full 20 points. Links only to its own site get 5.
- **Internal mail from a company's role mailbox**, such as `IT Helpdesk <it@contoso.com>` with a logo and a link to a form, gets `SENDER_DOMAIN_UNRELATED` (20 points) if it never names the company and no DMARC pass proves the sender. With a pass it gets 5. Microsoft 365 usually writes `dmarc=none` for mail inside one organization, so there it still gets 20.
- **An office machine that links to a public site**, such as a copier sending as `scan@mfp-2floor` with the maker's website in its footer, gets `SENDER_DOMAIN_NO_TLD` (20 points).
- **A club or school that writes in Bcc** gets `RECIPIENT_NOT_SHOWN` (10 points). One more finding, such as a Reply-To on another domain, makes it `SUSPICIOUS`.
- **A listed brand's country site, regional club or partner that isn't in the list**, such as Lidl in a small country or a site like `adac-example.de`, gets `DISPLAY_NAME_BRAND_MISMATCH` (10 points), and 10 more if its links have the brand as a word in the domain.
- **A small business with a listed brand's name in its own**, writing from a free mailbox whose address doesn't have the name, such as `Amazon River Tours <bookings22@gmail.com>`, gets 20 points.
- **An honest crypto newsletter or shop on someone else's platform** gets `CRYPTO_LURE` (20 points) if it asks the reader to claim, update or verify something and nothing in the address has its name. The same goes for a friend whose address doesn't have their name and who sends a link. Only 5 of the 166 legitimate emails I tune on mention crypto, so how often that happens isn't known.
- **A crypto newsletter called just "Ledger" or "Ripple"** gets `DISPLAY_NAME_BRAND_MISMATCH` (10 points) when it writes about hardware wallets or XRP, and `CRYPTO_LURE` brings it to 20 if it also asks for something, such as an update. With another word in the name, as in "Ledger Insights" from ledgerinsights.com, it stays at 10.
- **Honest sender names in Cyrillic or Greek are barely tested.** None of the 166 legitimate emails used for tuning has one, so false alarms on them are checked only with made-up names. 52 of the phishing emails do.
- **A server that writes its DMARC result in a lower header of its own**, below another under the same ID (OpenDMARC under OpenDKIM), gets no DMARC pass. Its findings stay as they would without one.

Short brand names and crypto.com are skipped in the one-character lookalike comparison, because they have too many honest neighbors.

## Queue and limits

- Uploads that arrive at the same moment can take the queue slightly over its 10,000 jobs. The stream is trimmed only past 20,000, and a pending job trimmed there would be lost.
- A crashed worker's job waits up to about 90 s before another worker picks it up: 60 s idle, plus one 30 s check.
- A `submit-dir` that finds the queue full retries until its `--timeout`.
- After 50 Reply-To addresses, an address is kept only if a rule could still score it, so padding the list can't hide the one that matters. The score is the same as on the whole list, and the report says how many were dropped.
