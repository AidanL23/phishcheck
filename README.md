# PhishCheck

<!-- Shows the latest CI result on main; clicking it opens the run history -->
[![ci](https://github.com/AidanL23/phishcheck/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/AidanL23/phishcheck/actions/workflows/ci.yml)

PhishCheck automates the first five minutes of a SOC phishing ticket. Give it a suspicious `.eml` file and it returns the header, link, attachment and sender-domain findings with their evidence, a score where every point traces to a finding, and a verdict: clean, suspicious or likely phishing. It never fetches a link or opens an attachment. It is a triage aid, not a mail filter: on 12,862 real phishing emails, 39% still scored `CLEAN`, and 4 of 113 legitimate emails were flagged (see [Testing](#testing)).

## Demo

<!-- Real output from the Docker stack. Recapture it if rules or weights change. -->
`samples/synthetic/lookalike.eml` links to `paypa1.com` (a digit 1 for the letter l):

```console
$ phishcheck submit samples/synthetic/lookalike.eml --wait
submitted lookalike.eml: 834 bytes, sha256 b92e389aac58…
bc547ccf-823c-4893-9626-004b2061d55f
QUEUED   0.0s
RUNNING  +2.5ms    (7ac6c95ac128-1543)
DONE     +53.4ms
verdict   LIKELY_PHISHING (score 55)
file      lookalike.eml
sha256    b92e389aac5839c9caffb85a50e9b89aebafaab171bbc72e569a68f6629ac821
job       bc547ccf-823c-4893-9626-004b2061d55f
worker    7ac6c95ac128-1543 at 2026-12-07 21:00:11

findings (3)
  HIGH  SENDER_DOMAIN_NXDOMAIN  +30  From domain "payment-alerts.example.org": no MX, address or TXT records
  HIGH  URL_LOOKALIKE_DOMAIN    +25  paypa1.com ~ paypal.com
  INFO  AUTH_RESULTS_UNTRUSTED  +0   mx.example.com; spf=pass smtp.mailfrom=payment-alerts.example.org; dkim=pass header.d=payment-alerts…
```

The same report as JSON, trimmed with `jq`:

```json
{
  "verdict": "VERDICT_LIKELY_PHISHING",
  "score": 55,
  "findings": [
    {
      "rule_id": "SENDER_DOMAIN_NXDOMAIN",
      "severity": "SEVERITY_HIGH",
      "points": 30,
      "evidence": "From domain \"payment-alerts.example.org\": no MX, address or TXT records"
    },
    {
      "rule_id": "URL_LOOKALIKE_DOMAIN",
      "severity": "SEVERITY_HIGH",
      "points": 25,
      "evidence": "paypa1.com ~ paypal.com"
    },
    {
      "rule_id": "AUTH_RESULTS_UNTRUSTED",
      "severity": "SEVERITY_INFO",
      "points": 0,
      "evidence": "mx.example.com; spf=pass smtp.mailfrom=payment-alerts.example.org; dkim=pass header.d=payment-alerts.example.org; dmarc=pass header.from=payment-alerts.example.org"
    }
  ],
  "urls": [
    "https://paypa1.com/disputes"
  ]
}
```

<!-- Heads off two questions: why the score is high, and how a missing domain "passed" auth -->
The sample is synthetic and its sender domain doesn't exist, which is why `SENDER_DOMAIN_NXDOMAIN` fires. Without it, the lookalike link alone scores 25 (`SUSPICIOUS`). The `pass` results in its Authentication-Results header are made up too; no trusted server is configured, so they are shown but ignored.

## Architecture

```mermaid
%% Numbers follow one email through the system. Dashed lines are side paths.
flowchart LR
  CLI["phishcheck CLI"]

  subgraph stack["Docker Compose"]
    API["API<br/>gRPC :50051"]

    subgraph redis["Redis"]
      KV[("email, job, report<br/>7-day TTL")]
      JOBS[["phishcheck:jobs<br/>job IDs only"]]
      DEAD[["phishcheck:jobs:dead"]]
    end

    W["Worker x2<br/>consumer group"]
  end

  DNS(["DNS"])

  CLI -->|"① upload in 64 KB chunks"| API
  %% XADD is last, so a worker never sees a job ID before its email exists
  API -->|"② email, then job state"| KV
  API -->|"③ XADD job ID"| JOBS
  JOBS -->|"④ XREADGROUP or XAUTOCLAIM"| W
  W -->|"⑤ report, then DONE"| KV
  W -->|"⑥ XACK"| JOBS
  KV -->|"⑦ watch status, get report"| API
  API -->|"⑦"| CLI

  W -.->|"after 3 starts"| DEAD
  %% Only sender domains are looked up; link hostnames are never resolved
  W -.->|"From and Reply-To domains only"| DNS
```

Only the job ID goes on the stream; the email stays under its own key (the claim-check pattern). A worker that crashes leaves its job unacknowledged, and another worker reclaims it.

## Run it

<!-- Checked again from a clean clone before the release tag -->
Needs Go and Docker with Compose v2. Ports 6379 and 50051 must be free.

```bash
docker compose -f deploy/docker-compose.yml up --build -d --wait   # Redis, API, two workers
docker compose -f deploy/docker-compose.yml ps                     # all should be healthy or running
go run ./cmd/phishcheck submit-dir samples/synthetic --wait        # analyze every sample
docker compose -f deploy/docker-compose.yml logs worker            # one JSON line per event
```

Most sample sender domains are made up, so expect `SENDER_DOMAIN_NXDOMAIN` on them. `make down` stops the stack and deletes Redis's data.

<!-- Update these scores if weights or trust settings change -->
Three attack samples come out `CLEAN` in this stack. `auth-fail.eml` scores 0 because no mail server is trusted; trusting `mx.example.com` makes it 45 (`SUSPICIOUS`). `auth-forged.eml` (payroll fraud) and `replyto-mismatch.eml` (invoice fraud, 10 points) rely on the wording of a plain-text message, which no rule analyzes.

For a faster loop while editing Go, run only Redis in Docker and the rest with `go run`:

```bash
docker compose -f deploy/docker-compose.yml stop api worker   # frees port 50051; keeps Redis and its data
docker compose -f deploy/docker-compose.yml up -d redis
go run ./cmd/api       # terminal 1
go run ./cmd/worker    # terminal 2
go run ./cmd/phishcheck submit samples/synthetic/clean.eml --wait   # terminal 3
```

Stop the `go run` processes with Ctrl+C, then `docker compose -f deploy/docker-compose.yml up -d` brings back the full stack.

Settings are environment variables (see `internal/config`). The one to know is `PHISHCHECK_TRUSTED_AUTHSERV`, the authserv-id your receiving mail server writes. `PHISHCHECK_DNS_TIMEOUT` (default 3s) applies to each DNS lookup; an email can need 10 one after another, so the worker refuses 5s or more, which would not fit in the 50 s job timeout. The Compose file does not pass it to the workers yet, so the `AUTH_*_FAIL` rules only work with the `go run` loop.

## What it checks

<!-- One row per finding ID. Update these when a rule is added or changed. -->
**Headers**

| Rule | Severity | Fires when |
|---|---|---|
| `REPLY_TO_MISMATCH` | Medium | Reply-To's registered domain differs from From's |
| `DISPLAY_NAME_EMBEDDED_ADDRESS` | High | The display name holds an address from another domain |
| `DISPLAY_NAME_BRAND_MISMATCH` | Medium | The display name names one of 24 brands and the address isn't on that brand's domain |
| `DISPLAY_NAME_OBFUSCATED` | Medium | The display name hides invisible characters inside a word, or mixes in lookalike letters, as in `PаyPal` with a Cyrillic `а` |
| `SENDER_DOMAIN_NO_TLD` | Low | The From or Reply-To domain is a single label, as in `no-reply@mailer` |
| `SENDER_DEFAULT_TENANT_DOMAIN` | High | From is on `*.onmicrosoft.com`, the default domain of a new Microsoft 365 tenant. Organizations send from their own domain |
| `RETURN_PATH_MISMATCH` | Low | The topmost Return-Path, where bounces go, has a different registered domain than From. Bulk mail services do this legitimately, so it only adds to other findings |
| `AUTH_DMARC_FAIL` | High | A trusted Authentication-Results header says `dmarc=fail` |
| `AUTH_SPF_FAIL` | Medium | A trusted header says `spf=fail` or `softfail` |
| `AUTH_DKIM_FAIL` | Medium | A trusted header says `dkim=fail` |
| `AUTH_RESULTS_UNTRUSTED` | Info | A header isn't from the trusted server; its claims are shown but ignored |
| `AUTH_RESULTS_MISSING` | Info | There is no Authentication-Results header |

**Links** (read from the email, never fetched or resolved)

A Safe Links or ClickTime link is judged by where it sends the click, not by the gateway's domain. Hosts are read as a browser reads them, so fullwidth letters, ideographic full stops and invisible characters don't disguise a domain. Link text is read as a person reads it: only a four-part address such as `185.220.101.4`, or a three-part one ending in five digits or more such as `185.220.26132`, counts as an IP, so prices like `15.50`, `1.234.567` and dates like `01.11.2025` don't. A block element whose `style` draws it inline runs on from the text beside it, as a browser draws it, and text on separate lines or in separate cells isn't joined into one word, unless the next piece starts with a dot or hyphen, the last ends with one (`portal.acme</div><div>.com`), one word goes on a domain or address after its dot (`www.paypal.</div><div>com`), or a label is split inside (`www.irs.g</div><div>ov`): CSS can draw those side by side. A listed brand's domain counts wherever it is split (`www.payp</div><div>al.com`), also after a word in a block of its own (`Visit</div><div>paypal.c</div><div>om`).

| Rule | Severity | Fires when |
|---|---|---|
| `LINK_TEXT_MISMATCH` | High | The link text names one site and the link goes to another. It is Low instead when the link goes to the From domain, a trusted header says `dmarc=pass` for that domain, and the text names no listed brand: marketing mail sends clicks through its own tracker while the text names a related site |
| `URL_IP_HOST` | High | The host is an IP address, including decimal, hex, octal and short forms |
| `URL_LOOKALIKE_DOMAIN` | High | The domain is one character away from a brand's, as in `paypa1.com`, or spells a brand's domain with letters from another alphabet, as in `pаypаl.com`. Short names and crypto.com are skipped in the one-character comparison: they have too many honest neighbors |
| `URL_CREDENTIALS_IN_URL` | Medium | There is a username before `@` |
| `URL_PUNYCODE` | Medium | The host uses international characters |
| `URL_BRAND_IN_UNRELATED_DOMAIN` | Medium | A brand name is in the host but the domain isn't the brand's |
| `URL_SHORTENER` | Low | The link goes through one of 10 URL shorteners |

**Sender domains** (DNS lookups on From and Reply-To only)

| Rule | Severity | Fires when |
|---|---|---|
| `SENDER_DOMAIN_NXDOMAIN` | High | MX, address and TXT lookups all come back "not found" |
| `SENDER_DOMAIN_NO_MX` | Medium or High | No MX record (High if there is no address record either) |
| `SENDER_DOMAIN_NO_SPF` | Medium | No `v=spf1` TXT record |
| `DNS_LOOKUP_FAILED` | Info | A domain could not be fully checked; never scored |

Companies often send from a subdomain such as `news.example.com` that has no records of its own. Attackers do the same with random subdomains of a domain they own, and neither DNS nor DMARC can tell the two apart: whoever owns `example.com` passes DMARC for all its subdomains. But that owner could send from `example.com` itself and never get these findings, so dropping them gives an attacker nothing new. `SENDER_DOMAIN_NXDOMAIN` and `SENDER_DOMAIN_NO_MX` are dropped for a From subdomain only when a trusted Authentication-Results header says DMARC passed for that From domain and the registered domain (`example.com`) has an MX record. A subdomain with no records at all then gets no DNS finding, not even `SENDER_DOMAIN_NO_SPF`, which one with an address record but no SPF keeps.

**Attachments** (filename and first bytes; never opened)

| Rule | Severity | Fires when |
|---|---|---|
| `ATTACHMENT_RISKY_TYPE` | Medium or High | The extension can run code or hide a payload |
| `ATTACHMENT_DOUBLE_EXTENSION` | High | A document extension hides an executable one, as in `invoice.pdf.exe` |
| `ATTACHMENT_CONTENT_MISMATCH` | Medium or High | The first bytes contradict the extension |

**Parser**

| Rule | Severity | Fires when |
|---|---|---|
| `PARSE_ERROR` | Info | Part of the email didn't parse cleanly, so rules may have missed it |

## How it works

**Claim-check queue.** The CLI streams the email to the API in 64 KB chunks (25 MB cap by default). The API stores it in Redis and puts only the job ID on a stream. Emails, job state and reports expire after 7 days by default.

**Crash recovery.** Workers share one consumer group and acknowledge a job only after recording its outcome. Every 30 s each worker uses `XAUTOCLAIM` to take over jobs pending for more than 60 s. A job that has started 3 times without finishing goes to the `phishcheck:jobs:dead` stream. Delivery is at-least-once, so a reclaimed job is analyzed again from the start. See the [failure model](docs/queue-failure-model.md) and the [crash demo](docs/crash-demo.md).

**Trusted Authentication-Results.** Anyone can add this header, so it counts only when its authserv-id matches `PHISHCHECK_TRUSTED_AUTHSERV`. With nothing configured, nothing is trusted. A failure counts from any trusted header. A DMARC pass, which removes or lowers findings, counts only from the topmost trusted header: your server adds its own above the headers the message arrived with, so a lower one claiming the same ID may be the sender's.

**No network access to anything in the mail body.** The worker never fetches a URL or opens an attachment, and CI fails if worker code imports `net/http`. Its only lookups are DNS queries for sender domains, because resolving a per-recipient link hostname could tell an attacker who opened the mail.

**Scoring.** Every point belongs to one finding.

| Severity | Points |
|---|---|
| High | 20 |
| Medium | 10 |
| Low | 5 |
| Info | 0 |

`ATTACHMENT_DOUBLE_EXTENSION` and `SENDER_DOMAIN_NXDOMAIN` are worth 30. `AUTH_DMARC_FAIL`, `DISPLAY_NAME_EMBEDDED_ADDRESS`, `LINK_TEXT_MISMATCH` and `URL_LOOKALIKE_DOMAIN` are worth 25; a Low `LINK_TEXT_MISMATCH` is worth 5. One rule adds at most twice its weight.

| Score | Verdict |
|---|---|
| 0 to 19 | `CLEAN` |
| 20 to 49 | `SUSPICIOUS` |
| 50 and up | `LIKELY_PHISHING` |

## Security notes

<!-- Only claims the code or CI backs up. Gaps go under Known limitations. -->
- **Email is treated as hostile.** The worker never fetches a URL or opens an attachment. CI fails on a direct `net/http` import in worker code, which guards against mistakes but is not a sandbox.
- **Minimal images.** The API and worker run on distroless images with no shell, as non-root user 65532 (CI checks the user). They are about 8 and 9 MB of image content, 34 and 39 MB on disk.
- **Local use only.** gRPC has no TLS or authentication and Redis has no password. Compose publishes both on `127.0.0.1` only.
- **Stored mail is sensitive.** Redis holds the whole raw email, attachments included, and its report. Keys expire after 7 days by default; `make down` deletes the volume.
- **Terminal output is escaped.** Text from an email is cleaned before the CLI prints it. `--json` output and service logs are not terminal-safe.
- **Real samples stay out.** `samples/real/` is gitignored, and the Docker build context allows only Go source and module files.

## Testing

```bash
make test               # unit tests, Redis faked in memory
make e2e                # CLI, API, worker and a throwaway Redis (needs Docker, jq and DNS)
make test-integration   # needs Redis on localhost:6379; flushes databases 14 and 15 only
go test -run '^$' -fuzz '^FuzzParse$' -fuzztime 60s ./internal/email   # fuzz the parser
go test -tags real -run '^TestParseCorpus$' -v ./internal/email        # needs samples/real/
```

- **Unit tests** cover parsing, each rule, scoring, the queue's ack and reclaim decisions, and CLI output.
- **Golden tests** compare the full report for each synthetic sample with a saved copy, using fake DNS.
- **Integration and end-to-end tests** run the pipeline against a real Redis.
- **CI** runs on every pull request with the race detector, and checks that generated protobuf code is current.

**Real-corpus runs** (2026-12-17) on two sets: 12,862 phishing emails from [phishing_pot](https://github.com/rf-peixoto/phishing_pot), and 113 legitimate emails from one personal inbox (newsletters, receipts and account notices), which stay out of the repository.

| Verdict | phishing_pot | Legitimate mail |
|---|---|---|
| `CLEAN` | 39.0% (5,010) | 96.5% (109) |
| `SUSPICIOUS` | 47.1% (6,063) | 2.7% (3) |
| `LIKELY_PHISHING` | 13.9% (1,789) | 0.9% (1) |

So 61% of the phishing was flagged, and the false-positive rate was 4 of 113 (3.5%). A sample this small only bounds it roughly: between about 1% and 9% at 95% confidence. What still flags those four is under [Known limitations](#known-limitations).

Each set ran with its receiving server trusted: `mx.google.com` for the inbox, and `mx.microsoft.com` for phishing_pot. phishing_pot has no single receiving server, so that ID only shows the mechanism. The table replays the final code with recorded DNS answers; a live `submit-dir` run of the code just before the last fix ([#52](https://github.com/AidanL23/phishcheck/issues/52)) agreed with its replay to within 2 emails per verdict. Before setting `PHISHCHECK_TRUSTED_AUTHSERV` on real mail, confirm your server strips incoming headers that claim its ID.

See [docs/TESTING.md](docs/TESTING.md) for what each layer covers.

## Known limitations

- **Some links get past the rules.** 1000 different links placed first push later ones past the cap. `<base>` and meta refresh links aren't extracted, and a domain split across two nested links isn't compared.
- **Some rules over-report.** Links rewritten by Proofpoint URL Defense still trigger `LINK_TEXT_MISMATCH`; Outlook Safe Links and Symantec ClickTime links are unwrapped first. "Ledger" is also an ordinary word: an accounting site such as `ledger.acme-accounting.com` gets `URL_BRAND_IN_UNRELATED_DOMAIN` (10 points), and a domain one letter from ledger.com or ledger.fr, such as `pledger.com`, `ledgerx.com` or `leger.fr`, gets `URL_LOOKALIKE_DOMAIN` (25 points). "Correios" is Portuguese for post too: another country's post office signing as "Correios de Cabo Verde" gets `DISPLAY_NAME_BRAND_MISMATCH` (10 points); only Brazil's correios.com.br and Portugal's ctt.pt are listed. `mercadopago.com.ve` gets `URL_LOOKALIKE_DOMAIN` as one letter from mercadopago.com.pe: MercadoLibre left its Venezuelan business in 2017, so it isn't listed among Mercado Pago's country sites. Details on the link and rule gaps are in the [Day 4 review](docs/review/2026-12-04-day4.md).
- **Many phishing emails score `CLEAN`.** 39% of phishing_pot did (see Testing). Known gaps include brands outside the list of 24 and senders with no TLD (`SENDER_DOMAIN_NO_TLD` is Low, so alone it still scores `CLEAN`); see the open GitHub issues.
- **A capitalized domain split after its dot is missed.** `paypal.</div><div>COM` or `paypal.</div><div>Com` in link text reads as two words, as a sentence followed by one capitalized word must: `shipped.</div><div>UPS`, `30s.</div><div>How?` and `Mutual.</div><div>INSURANCE` would read as domains. Main joined all of them. A split inside a label also stops where the label so far is a whole TLD, as `mercadopago.com</div><div>paypal` must, so `www.p</div><div>a</div><div>ypal.com` stops at `.pa`.
- **A domain hidden by splitting off its first letters is missed unless it is a listed brand's.** `<td>s</td><td>potify.com</td>` on a link to potify.com draws as spotify.com, but cells, and blocks drawn inline by a CSS class or a `<style>` sheet, read as separate words, as `<div>Visit</div><div>example.com</div>` must. Only a `style` attribute on the element itself is read. Main read all of these glued, which flagged the honest ones too.
- **Short IP forms in link text are missed.** A browser opens `185.14448788` or `3118230036` as 185.220.101.4, but two-part and one-part numbers in text read as numbers (`3.14159`, `12.500`), as does a three-part one whose last part has fewer than five digits.
- **A brand split after words in blocks of their own can be padded out.** For `Visit</div><div>paypal.c</div><div>om`, PhishCheck also reads the domain from after each lone word a split label pulls in, and counts it for a listed brand only. It keeps 20 of these words per link so a huge link can't copy itself once per block. A sender who passes DMARC for its own domain can fill those 20 with split pieces of that domain first; the brand after them then reads as `Visitpaypal.com`, and the link is reported LOW instead of HIGH.
- **Microsoft 365 system mail looks like a new tenant.** A bounce from `postmaster@<tenant>.onmicrosoft.com` gets `SENDER_DEFAULT_TENANT_DOMAIN` (High), as an attacker's tenant would. Neither the address nor a DMARC pass tells them apart.
- **Some legitimate mail is flagged.** 4 of 113 legitimate emails were (see Testing). Two came from sender subdomains with no DNS records, in mail whose trusted header gave no DMARC result, so the subdomain exception didn't apply. One went through Amazon SES, whose click tracker (`awstrack.me`) isn't unwrapped. One was a shop mailing from a Gmail address through a mailing service, which fails DMARC. The sample is one person's inbox, so other mail will differ.
- **A DMARC-passing sender can mislabel its own links.** When a link goes to the From domain and DMARC passes, `LINK_TEXT_MISMATCH` is only Low (5 points) unless its text names a listed brand. An attacker who owns a domain, or sends through a platform that passes DMARC, can show a brand outside the list, such as Spotify, and get 5 points instead of 25.
- **Message wording is not analyzed.** A text-only scam such as invoice or payroll fraud can score `CLEAN`.
- **Health checks are shallow.** The API reports healthy even if Redis goes away after startup, and the workers have no health check.
- **The DNS rules trust the resolver.** If the worker's resolver answers "not found" for every name, every email gets `SENDER_DOMAIN_NXDOMAIN`. A legitimate sender whose domain has no MX or address record scores 20 on its own, which is `SUSPICIOUS`, unless the exception for subdomains above applies. A domain whose name servers drop queries gets only an Info note, so it avoids these findings. The lookups hit real DNS, so `make e2e` needs network access.
- **Trusting Authentication-Results depends on your mail server.** It's only safe if the server named in `PHISHCHECK_TRUSTED_AUTHSERV` strips incoming Authentication-Results headers that carry its own authserv-id (RFC 8601 §5). If it doesn't, and it writes no Authentication-Results header of its own, an attacker can add a header with that ID claiming `pass`. A server that writes its DMARC result in a lower header of its own, below another under the same ID (OpenDMARC under OpenDKIM), gets no pass: its findings stay as they would without one.
- **Some lookalike letters get past the display-name rules.** A word is folded to Latin only if it has at least one Latin letter and all its other letters are in a short table of Cyrillic, Greek, Armenian, Cherokee and Tai Le lookalikes. A brand written entirely in Cyrillic lookalikes, or with a letter outside the table, isn't caught. Neither is a Latin swap such as `lNC` with a small L. Some honest mixed names do fire, such as `SMSка`; alone that scores 10, still `CLEAN`.
- **Plaintext and unauthenticated.** The API listens without TLS or auth, and gRPC reflection is on. It's meant for a local machine only.
- **A failed enqueue strands a job.** If the email and job hash are written but the XADD fails, the job says QUEUED with nothing on the stream. No worker will ever pick it up; it disappears when its TTL expires.
- **The queue holds 10,000 jobs.** Once 10,000 are waiting or running, the API refuses new emails with "queue full, try again later" and stores nothing. `submit-dir` waits and resends until its `--timeout`; `submit` prints the message and exits. Uploads that arrive at the same moment can go slightly over. The stream is trimmed only past 20,000, and a pending job trimmed there would still be lost.
- **Long Reply-To lists are cut.** After 50 addresses, an address is kept only if a rule could still score it, so padding the list can't hide the one that matters, and the score is the same as on the whole list. The report says how many were dropped.
- **Recovery is slow by design.** A crashed worker's job waits up to about 90 s (60 s idle plus one 30 s reclaim tick) before another worker picks it up.
- **WatchReport polls.** It re-reads the job hash every 500 ms rather than using pub/sub. That's fine at this scale.

## Not built, on purpose

<!-- Scope choices for v0.1.0, not bugs -->
- **Postgres history:** reports expire from Redis; searching past verdicts comes first in any next version.
- **TLS and auth on gRPC:** needed before the API leaves one machine.
- **Enrichment APIs:** no reputation or sandbox lookups, so no email data goes to third parties.
- **Web UI:** the CLI covers the workflow.
- **Kubernetes:** Compose is enough for one machine.
- **Secrets management:** the local stack has no secrets to manage.

## License

MIT. See [LICENSE](LICENSE).