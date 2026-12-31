# Changelog

Notable changes to PhishCheck. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html). Before 1.0.0, a minor version can include breaking changes.

Changes to scores or verdicts are always listed.

## [Unreleased]

### Added

- A phishing email forwarded as an attachment is analyzed. When an email holds one attached email, both are scored and the higher score counts. Links, attachments and findings of the other one are listed too, for 0 points. Such mail scored `CLEAN` before, so scores can rise. In the attached email, an SPF, DKIM or DMARC failure from your trusted server counts, but a DMARC pass excuses nothing. (#75)
- `ATTACHED_EMAIL` (Info) says which of the two emails the score is from, and `ATTACHED_EMAIL_SKIPPED` (Info) that an attached email was not analyzed. (#75)
- `submit-dir` names the files it skipped. (#75)
- The text report explains each finding, starts with the email's From, Subject, Date and SPF, DKIM and DMARC results (marked trusted or not), and lists attachments. Repeats of one rule are grouped. (#76)
- The worker logs a warning when it starts with no trusted mail server. With none set, the text report suggests the server that wrote an email's login results as the value for `PHISHCHECK_TRUSTED_AUTHSERV`. It is never trusted by itself, and scores don't change. With one set that didn't match, the report shows the setting, so a typo stands out. `email.auth.trusted_server` in `--json` has it too. (#77)
- `email` in the `--json` report and the API: the same summary. It is missing from reports made before this version. (#76)

- The text report has an `unchecked` line under the verdict when something couldn't be checked: login results, DNS lookups, an attached email or parts that did not parse cleanly. With an attached email, failed lookups and parse problems of both emails are listed. `submit-dir --wait` counts such emails. (#78)

### Changed

- The text report and the `submit-dir` table use clearer verdicts: "Nothing found" (score 0) and "Low score" (1 to 19) instead of `CLEAN`, "Suspicious", and "High risk" instead of `LIKELY_PHISHING`. A script that reads the text needs a change. `--json`, the API and scores are the same. (#78)
- `PHISHCHECK_TRUSTED_AUTHSERV` works with the `;` that follows the name in the header. Before, `mx.google.com;` trusted nothing, so scores can change if yours was set that way. A value that can't be a server's name, such as `spf=pass` or a list of names, stops the worker and the API at startup. (#77)
- Evidence starts with the part that matters: `dmarc=fail` for the `AUTH_*` rules, the link's real host for `LINK_TEXT_MISMATCH` and `URL_CREDENTIALS_IN_URL`. A script that reads their `evidence` in `--json` may need a change. Scores are the same. (#76)
- A file that isn't an email, such as a saved web page, fails with a clear message instead of scoring `CLEAN`. An Outlook `.msg` file fails with advice to save it as `.eml`. (#75)
- An attachment whose type has a stray `boundary` setting is checked. Before, its content was ignored, so a program named `invoice.pdf` gave no `ATTACHMENT_CONTENT_MISMATCH`. (#75)
- An email whose file starts with a blank line or a byte order mark has its headers read. Before, its sender and subject were missed, so its score can change. (#75)

## [0.3.0] - 2026-12-27

This release flags far more phishing: 88.2% of 3,868 held-back emails from a phishing collection, up from 65.9% in 0.2.2.

**It also missed its own bar.** The bar was more phishing than 0.2.2 and no more false positives, and it flags 19 of 81 held-back legitimate emails where 0.2.2 flags 18. `SENDER_DOMAIN_UNRELATED` is the new rule responsible, for 3 emails from 2 senders. It was kept because leaving it out would lose about 9.5 points of the phishing set, and 3 emails are too few to judge it by. That will be decided again with new honest mail.

**The false-positive rate is much higher than earlier releases claimed:** about 23%, not 3.5%. The old figure came from emails the rules had been adjusted to. See the [results](README.md#results).

### Added

- `AUTH_SENDER_UNVERIFIED` fires when your trusted server found nothing that backs up the From domain: SPF and DKIM didn't pass for it, and it has no DMARC policy. It is Medium (15 points), or Low (5) when another domain signed the mail, and the points of the SPF, DKIM and no-SPF-record findings count toward it. Scores rise for such mail. (#69)
- `SENDER_DOMAIN_UNRELATED` fires when a mail has a link and the sender's domain appears nowhere in it: not in the sender's name, the subject, the text or any link. It is High (20 points), or Low (5) for a plain note, a mailbox such as `bob@` from Bob Lee, or links only to the site of the sender's name. It needs no trusted server and no brand list. Many phishing emails that scored `CLEAN` are now `SUSPICIOUS`. (#70)
- `SENDER_ADDRESS_UNREADABLE` (High, 20 points) fires when From is missing or holds no readable address and the mail has a link to a public site outside the recipient's own company. (#71)
- `RECIPIENT_NOT_SHOWN` (Medium) fires when To and Cc show no address. Points for a failed SPF or DKIM check, a missing SPF record or an unverified sender count toward it. (#71)
- `FREE_MAILBOX_ORGANIZATION` (Medium) fires on a bank's, a brand's or a case number's name on a free mailbox whose address has nothing of the name. (#71)
- `MONEY_OFFER` (Medium) fires on an offer of a fortune, such as an inheritance, in a mail with no link. (#71)
- `PRESSURE_WORDING` (Low) fires on a threat or deadline next to a request, in English, German, Portuguese and French. (#62)
- `CRYPTO_LURE` fires on mail that wants something done with the reader's crypto, such as claiming an airdrop or verifying a wallet, from a sender whose name fits neither its domain nor its address. It is High (20 points), or Low (5) with no link or attachment to open. (#87)
- 18 more brands: Coinbase, Binance, OpenSea, Trezor, Ripple, Nubank, Banco do Brasil, Itaú, Lidl, ADAC, AOK, McAfee, Costco, Walmart, Home Depot, Harbor Freight, Temu and AARP. Every brand rule uses them, so scores can rise. Mercado Livre now counts as Mercado Pago. (#71)
- A sender called just "Ledger" gives `DISPLAY_NAME_BRAND_MISMATCH` when the mail is about its wallets. (#64)

### Changed

- `SENDER_DOMAIN_NO_TLD` is High (20 points), not Low, for a From address when the mail has a link to a public site outside the recipient's own company. Many phishing emails that scored `CLEAN` are now `SUSPICIOUS`. (#71)
- `SENDER_DOMAIN_UNRELATED` is Low for mail only to colleagues on the sender's own domain when DMARC passed. (#71)
- A From that lists several plain addresses on one domain is read as the last of them. Before, the sender counted as unreadable. (#71)
- `LINK_TEXT_MISMATCH` is Low (5 points), not High (25), when the link goes through a known click tracker or link-checking gateway, DMARC passed for the sender and the text names no listed brand. Scores fall for such mail. (#74)

## [0.2.3] - 2026-12-26

### Changed

- The link-text and sender-name checks no longer look for several rare disguises that caught nothing in 9,160 real emails, whose scores are all unchanged. Mail that uses one can score lower: a domain split across table cells or blocks gives `LINK_TEXT_MISMATCH` only when it is a listed brand's own, and some names with broken encoding or unusual blank characters are missed. [Known limitations](docs/known-limitations.md) lists them. (#67)

### Fixed

- A sender whose name shows its own address with a sign or word stuck to it, such as `jane@x.com™`, no longer gets `DISPLAY_NAME_EMBEDDED_ADDRESS`. (#67)
- A stray space before the `>` in From no longer hides the sender's address, an address with no closing `>` or no brackets at all is read, and the display name is checked even when no address can be. One broken address in a Reply-To list no longer hides the others. Such emails skipped sender rules before, so their scores can rise. (#68)
- An `Authentication-Results` header that is encoded from end to end is now read, so SPF, DKIM and DMARC failures in it count when it names your trusted server. A pass in one proves nothing, because a server that removes forged headers may not look inside. (#68)
- A Proofpoint v3 link in a plain-text body is judged by its real destination even when that holds a `)`, `]`, quote or angle bracket. Before, it was cut there and judged on Proofpoint's own domain. (#58)
- Link text that is a file name, such as `backup.zip`, `README.md` or `main.py`, is no longer read as a website, so it no longer gives `LINK_TEXT_MISMATCH`. Text such as `https://evil.zip/login` still does. (#72)
- An international domain now matches its `xn--` form in `LINK_TEXT_MISMATCH`, `REPLY_TO_MISMATCH` and `DISPLAY_NAME_EMBEDDED_ADDRESS`, and `URL_PUNYCODE` is Low, not Medium, on a link to the sender's own international domain when DMARC passes for it. It stays Medium when the domain, or a name below it, looks like a listed brand. (#73)

## [0.2.2] - 2026-12-20

### Fixed

- Links rewritten by Proofpoint URL Defense (v1, v2 and v3) are now judged by where they lead. Scores change for mail with these links: the URL rules now check the real site, and link text that names it no longer gives `LINK_TEXT_MISMATCH`. (#24)
- An email no longer fails analysis when an Outlook Safe Links or Symantec ClickTime link hides a URL with invalid UTF-8. When such a link repeats its target and one copy holds a `;`, it is now judged as written, as other repeats already were. (#24)

## [0.2.1] - 2026-12-20

### Fixed

- The Docker Compose workers now receive `PHISHCHECK_TRUSTED_AUTHSERV` from the shell. Before, setting it had no effect there. Scores and verdicts in Docker change only if you set it: for example, `auth-fail.eml` goes from 0 to 45 with `mx.example.com` trusted. (#55)

## 0.2.0 and earlier

See the [release notes on GitHub](https://github.com/AidanL23/phishcheck/releases).

[Unreleased]: https://github.com/AidanL23/phishcheck/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/AidanL23/phishcheck/compare/v0.2.3...v0.3.0
[0.2.3]: https://github.com/AidanL23/phishcheck/compare/v0.2.2...v0.2.3
[0.2.2]: https://github.com/AidanL23/phishcheck/compare/v0.2.1...v0.2.2
[0.2.1]: https://github.com/AidanL23/phishcheck/compare/v0.2.0...v0.2.1
