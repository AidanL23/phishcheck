# Known limitations in detail

The README lists the limitations most likely to matter. This page has the rest: known ways a link or sender name gets past the rules, and honest mail the rules flag.

## Phishing that gets past the rules

### Link text

- **A capitalized domain split after its dot is missed.** `paypal.</div><div>COM` or `paypal.</div><div>Com` reads as two words, because a sentence followed by one capitalized word must: `shipped.</div><div>UPS`, `30s.</div><div>How?` and `Mutual.</div><div>INSURANCE` would otherwise read as domains.
- **A split inside a label stops where the label so far is a whole TLD**, as `mercadopago.com</div><div>paypal` must. So `www.p</div><div>a</div><div>ypal.com` stops at `.pa`.
- **A domain that hides its first letters in another cell is missed unless it is a listed brand's.** `<td>s</td><td>potify.com</td>` on a link to potify.com draws as spotify.com. Cells, and blocks drawn inline by a CSS class or a `<style>` sheet, read as separate words, as `<div>Visit</div><div>example.com</div>` must. Only a `style` attribute on the element itself is read.
- **A brand split after words in blocks of their own can be padded out.** For `Visit</div><div>paypal.c</div><div>om`, PhishCheck also reads the domain from after each lone word that a split label pulls in, and counts it for a listed brand only. It keeps 20 of these words per link, so a huge link can't copy itself once per block. A sender who passes DMARC for its own domain can fill those 20 with split pieces of that domain first. The brand after them then reads as `Visitpaypal.com`, and the link is Low instead of High.
- **Short IP forms are missed in link text.** A browser opens `185.14448788` or `3118230036` as 185.220.101.4. In text, two-part and one-part numbers read as numbers (`3.14159`, `12.500`), as does a three-part one whose last part has fewer than five digits. As a link's real host, every form is caught.

### Links that aren't compared

- Only one gateway is unwrapped. A link that Outlook rewrote and Proofpoint rewrote again is judged on Outlook's domain, so the real site isn't checked, and text that names it gives `LINK_TEXT_MISMATCH`.
- A Proofpoint link is judged as written, on Proofpoint's own domain, when it can't be decoded, when a v2 link holds a `%` or `+`, which Proofpoint never writes there, or when Proofpoint's published decoder and a browser would read its target as different sites, as with `http://paypal.com%2F@evil.net/` in a v3 link.
- 1000 different links placed first push later ones past the cap.
- `<base>` and meta refresh links aren't extracted.
- A domain split across two nested links isn't compared.

### Sender names

- A word is read as Latin only if it has at least one Latin letter, and all its other letters are in a short table of Cyrillic, Greek, Armenian, Cherokee and Tai Le lookalikes. So a brand name written entirely in Cyrillic lookalikes, or with a letter outside the table, isn't caught in a display name. In a link's domain, a brand spelled entirely in lookalikes is caught.
- Swaps between Latin letters, such as `lNC` with a small L, aren't caught.
- A sender with no TLD gets only `SENDER_DOMAIN_NO_TLD` (Low), which alone still scores `CLEAN`.

### DNS and authentication

- A domain whose name servers drop queries gets only an Info note, so it avoids the DNS findings.
- Trusting Authentication-Results is safe only if the server named in `PHISHCHECK_TRUSTED_AUTHSERV` strips incoming headers that carry its own authserv-id (RFC 8601 §5). If it doesn't, and it writes no header of its own, an attacker can add one with that ID claiming `pass`.

## Honest mail that is flagged

- **The 4 of 113 legitimate emails still flagged.** Two came from sender subdomains with no DNS records, in mail whose trusted header gave no DMARC result, so the subdomain exception didn't apply. One went through Amazon SES, whose click tracker (`awstrack.me`) isn't unwrapped. One was a shop mailing from a Gmail address through a mailing service, which fails DMARC.
- **"Ledger" is also an ordinary word.** An accounting site such as `ledger.acme-accounting.com` gets `URL_BRAND_IN_UNRELATED_DOMAIN` (10 points). A domain one letter from ledger.com or ledger.fr, such as `pledger.com`, `ledgerx.com` or `leger.fr`, gets `URL_LOOKALIKE_DOMAIN` (25 points).
- **"Correios" is Portuguese for post.** Another country's post office signing as "Correios de Cabo Verde" gets `DISPLAY_NAME_BRAND_MISMATCH` (10 points). Only Brazil's correios.com.br and Portugal's ctt.pt are listed.
- **`mercadopago.com.ve` gets `URL_LOOKALIKE_DOMAIN`**, as one letter from mercadopago.com.pe. MercadoLibre left its Venezuelan business in 2017, so it isn't listed among Mercado Pago's country sites.
- **Names that mix alphabets in one word**, such as `SMSка`, get `DISPLAY_NAME_OBFUSCATED`. Alone that scores 10, still `CLEAN`.
- **A server that writes its DMARC result in a lower header of its own**, below another under the same ID (OpenDMARC under OpenDKIM), gets no DMARC pass. Its findings stay as they would without one.

Short brand names and crypto.com are skipped in the one-character lookalike comparison, because they have too many honest neighbors.

## Queue and limits

- Uploads that arrive at the same moment can take the queue slightly over its 10,000 jobs. The stream is trimmed only past 20,000, and a pending job trimmed there would be lost.
- A crashed worker's job waits up to about 90 s before another worker picks it up: 60 s idle, plus one 30 s check.
- A `submit-dir` that finds the queue full retries until its `--timeout`.
- After 50 Reply-To addresses, an address is kept only if a rule could still score it, so padding the list can't hide the one that matters. The score is the same as on the whole list, and the report says how many were dropped.
