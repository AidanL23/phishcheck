# PhishCheck

<!-- Shows the latest CI result on main; clicking it opens the run history -->
[![ci](https://github.com/AidanL23/phishcheck/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/AidanL23/phishcheck/actions/workflows/ci.yml)

PhishCheck automates the first five minutes of a phishing ticket in a security operations center (SOC). Give it a suspicious `.eml` file and it returns:

- **findings** from the headers, links, attachments and sender's domain, each with its evidence
- **a score**, where every point traces to a finding
- **a verdict**, from "nothing found" to "high risk"

It never fetches a link or opens an attached file. It is a triage aid, not a mail filter: on emails held back while its newest rules were built, it flagged 88% of 3,868 from a phishing collection, but also 19 of 81 legitimate ones (see [Results](#results)).

It's written in Go: a command-line client, a gRPC API, and workers fed by a Redis queue. The current release is [v0.3.0](https://github.com/AidanL23/phishcheck/releases/tag/v0.3.0).

**Contents:** [Demo](#demo) · [Run it](#run-it) · [Configuration](#configuration) · [Results](#results) · [What it checks](#what-it-checks) · [How it works](#how-it-works) · [Security notes](#security-notes) · [Known limitations](#known-limitations) · [Testing](#testing) · [More documentation](#more-documentation)

## Demo

<!-- Real output from the Docker stack. Recapture it if rules or weights change. -->
`samples/synthetic/lookalike.eml` links to `paypa1.com`, with a digit 1 for the letter l:

```console
$ phishcheck submit samples/synthetic/lookalike.eml --wait
submitted lookalike.eml: 834 bytes, sha256 b92e389aac58…
d6e690e7-b918-4b73-a941-93157ef51d20
QUEUED   0.0s
RUNNING  +1.6ms    (ab39a6152e9d-cf72)
DONE     +69.5ms
verdict   High risk (score 60)
unchecked SPF, DKIM and DMARC results
from      "Payment Alerts" <alerts@payment-alerts.example.org>
subject   You sent a payment
date      Tue, 01 Dec 2026 09:30:00 -0500
auth      spf=pass dkim=pass dmarc=pass (from mx.example.com, not trusted, so ignored)
          if mx.example.com is your own mail server, set PHISHCHECK_TRUSTED_AUTHSERV to it; check first, as a sender can write this name
file      lookalike.eml
sha256    b92e389aac5839c9caffb85a50e9b89aebafaab171bbc72e569a68f6629ac821
job       d6e690e7-b918-4b73-a941-93157ef51d20
worker    ab39a6152e9d-cf72 at 2026-12-31 00:48:29

findings (4)
  HIGH    +30   SENDER_DOMAIN_NXDOMAIN
    Sender domain has no MX, address or TXT records, so it may not exist
    > From domain "payment-alerts.example.org": no MX, address or TXT records
  HIGH    +25   URL_LOOKALIKE_DOMAIN
    Link domain is one character away from a well-known brand's domain
    > paypa1.com ~ paypal.com
  LOW     +5    SENDER_DOMAIN_UNRELATED
    The sender's domain has nothing to do with the mail: not the sender's name, the subject, the text or any link
    > "example.org" is not mentioned; From: "Payment Alerts" <alerts@payment-alerts.example.org>
  INFO    +0    AUTH_RESULTS_UNTRUSTED
    Authentication-Results header not from the trusted server; its SPF/DKIM/DMARC claims were ignored
    > mx.example.com; spf=pass smtp.mailfrom=payment-alerts.example.org; dkim=pass header.d=payment-alerts.example.org; dmarc=pass header.from=payment-alerts.example.org
```

<!-- Heads off a question: how a missing domain "passed" auth -->
Each finding shows its points, what it means and the evidence after `>`. `auth` is what the email's own headers claim about SPF, DKIM and DMARC, and whether to believe it.

The sample is made up, and so is its sender domain, which is why `SENDER_DOMAIN_NXDOMAIN` fires. Its `pass` results are made up too: no mail server is trusted here, so they are shown but ignored.

## Run it

<!-- Checked again from a clean clone before each release tag -->
You need Go 1.27.3 or later and Docker with Compose v2. Ports 6379 and 50051 must be free.

```bash
docker compose -f deploy/docker-compose.yml up --build -d --wait   # Redis, API, two workers
go run ./cmd/phishcheck submit-dir samples/synthetic --wait        # analyze every sample
make down                                                          # stop, and delete Redis's data
```

The client has three commands. `make build` puts it at `bin/phishcheck`, or use `go run ./cmd/phishcheck` as above.

| Command | What it does |
|---|---|
| `phishcheck submit <file.eml> --wait` | Analyzes one email and prints the report. Long evidence and attachment lists are cut; `--json` has everything |
| `phishcheck submit-dir <dir> --wait` | Analyzes a folder and prints a table of verdicts |
| `phishcheck report <job-id> --json` | Prints a stored report again, here as JSON |

**Getting an `.eml` file:**
- **Gmail:** open the message, then ⋮ > "Download message".
- **Outlook on the web and new Outlook:** open the message, then ⋯ > save or download it as EML.
- **An Outlook that saves only `.msg`:** `.msg` files can't be read. Attach the message to a new email to yourself, then save that email as `.eml` in Outlook on the web.

**Forwarded as an attachment** works too: when the `.eml` holds one attached email, both are analyzed and the higher score counts. An `ATTACHED_EMAIL` note says which one that is. What was found in the other is listed too, marked and worth 0 points.

<!-- Update these scores if weights or trust settings change -->
**What to expect from the samples:** most sender domains are made up, so `SENDER_DOMAIN_NXDOMAIN` is common. Three attack samples score below 20:
- `auth-fail.eml` scores 0 because no mail server is trusted. Trusting `mx.example.com` makes it 45.
- `auth-forged.eml` (payroll fraud) and `replyto-mismatch.eml` (invoice fraud, 10 points) rely on wording that sounds like ordinary business mail.

**While editing Go**, run only Redis in Docker and the rest with `go run`:

```bash
docker compose -f deploy/docker-compose.yml stop api worker   # frees port 50051, keeps Redis's data
docker compose -f deploy/docker-compose.yml up -d redis
go run ./cmd/api       # terminal 1
go run ./cmd/worker    # terminal 2
go run ./cmd/phishcheck submit samples/synthetic/clean.eml --wait   # terminal 3
```

## Configuration

Settings are environment variables. The defaults work for a local run.

| Variable | Default | Meaning |
|---|---|---|
| `PHISHCHECK_TRUSTED_AUTHSERV` | none | The mail server whose SPF, DKIM and DMARC results to believe (see below) |
| `PHISHCHECK_DNS_TIMEOUT` | `3s` | Limit for each DNS lookup. Must be below 5s, because an email can need 10 and a job gets 50 s. Halved when another email is attached |
| `PHISHCHECK_MAX_EMAIL_BYTES` | 25 MB | Largest email accepted, in bytes |
| `PHISHCHECK_TTL` | `168h` | How long emails and reports are kept |
| `PHISHCHECK_GRPC_ADDR` | `:50051` | Address the API listens on |
| `PHISHCHECK_ADDR` | `localhost:50051` | Address the client connects to |
| `REDIS_ADDR`, `REDIS_PASSWORD` | `localhost:6379`, none | Redis connection |

**Set the trusted server for real mail.** Without it, the `AUTH_*_FAIL` rules never fire and far more legitimate mail is flagged (see [Results](#results)). Its value is the name your own server puts first in the `Authentication-Results` header it adds, up to the `;`:

| Your mail is received by | Value |
|---|---|
| Gmail | `mx.google.com` |
| Microsoft 365 or Outlook.com | `mx.microsoft.com` |

```bash
PHISHCHECK_TRUSTED_AUTHSERV=mx.google.com docker compose -f deploy/docker-compose.yml up --build -d --wait   # Docker
PHISHCHECK_TRUSTED_AUTHSERV=mx.google.com go run ./cmd/worker                                                # go run
```

- **Not sure of the name?** Submit an email you received. With no server set, the report names the one that wrote its header under `auth`. It is never trusted by itself, because a sender can write that header.
- **Older Microsoft mail can't be trusted.** Before autumn 2026 its header named no server and began with a result such as `spf=pass`. A value like that is refused, and so is a list: only one server can be trusted.
- **With nothing set,** the worker logs a warning when it starts.
- **Check first** that your server strips incoming headers that claim its name. Otherwise an attacker can forge a pass.
- **Set it every time you run `up`.** Running `up` again without it recreates the workers with no trusted server. A value left exported in your shell reaches them too.

## Results

<!-- The final check of 2026-12-27: v0.2.2 against main at 8d7b568, run once, with the same DNS answers for both. -->
Measured once, before v0.3.0, on emails held back from the start of that work: 3,868 from [phishing_pot](https://github.com/rf-peixoto/phishing_pot), and 81 legitimate ones (newsletters, receipts and account notices) from one person's two inboxes, which stay out of the repository.

| Verdict | Phishing set | Legitimate |
|---|---|---|
| `CLEAN` (0 to 19) | 11.8% (455) | 76.5% (62) |
| `SUSPICIOUS` (20 to 49) | 56.5% (2,185) | 22.2% (18) |
| `LIKELY_PHISHING` (50 and up) | 31.7% (1,228) | 1.2% (1) |

- **Flagged phishing: 88.2%, up from 65.9% in v0.2.2.** About 40% of phishing_pot is ordinary spam, estimated from 300 emails that two AI agents labelled separately.
- **False positives: 19 of 81 (23%), against 18 in v0.2.2.** The sample is small, so the true rate is roughly 16% to 34%. All 19 passed SPF, DKIM and DMARC. They are mostly small businesses and newsletters that send through a mailing service.
- **Earlier releases claimed 3.5%.** That was measured on the same emails the rules were adjusted to, which made it look far better than it is.
- **v0.3.0 missed its own bar by one email.** The bar was more phishing and no more false positives than v0.2.2. One new rule, `SENDER_DOMAIN_UNRELATED`, caused it. I kept the rule, and [design decisions](docs/design-decisions.md#7-where-are-the-false-positives) says why.
- **These rates need a trusted mail server.** With none set, 26 of the same 81 legitimate emails are flagged.

This is a fair test of the rules added since v0.2.2 only. The older ones were built with all of phishing_pot and 15 of the 81 legitimate emails in view.

That run trusted `mx.microsoft.com` for the phishing set, which only some of those emails name. With Microsoft's older headers, which name no server, trusted too, 90.8% are flagged.

## What it checks

<!-- One row per finding ID. Update these when a rule is added or changed. -->
Each finding adds points by severity, and the total sets the verdict.

| Severity | Points | | Total score | Text report | `--json` and API |
|---|---|---|---|---|---|
| High | 20, 25 or 30 | | 50 and up | High risk | `VERDICT_LIKELY_PHISHING` |
| Medium | 10 or 15 | | 20 to 49 | Suspicious | `VERDICT_SUSPICIOUS` |
| Low | 5 | | 1 to 19 | Low score | `VERDICT_CLEAN` |
| Info | 0 | | 0 | Nothing found | `VERDICT_CLEAN` |

**The higher the score, the more warning signs were found.** There is no upper limit, but the strongest cases come out around 100: about 2% of the phishing emails I tune on reach it, and the highest scores 145. It isn't a percentage.
- **"Nothing found" doesn't mean safe.** 5% of those phishing emails score 0. An `unchecked` line under the verdict says what couldn't be checked, such as DNS or login results.
- **"High risk" means don't trust the sender.** It doesn't prove phishing, because ordinary spam can score high too.

High findings are worth 20 and Medium ones 10 unless marked below. One rule adds at most twice its weight, so many copies of one problem can't decide the verdict alone.

### Sender and headers

| Rule | Severity | Fires when |
|---|---|---|
| `DISPLAY_NAME_EMBEDDED_ADDRESS` | High (25) | The display name holds an address from another domain |
| `DISPLAY_NAME_BRAND_MISMATCH` | Medium | The display name names a listed brand, but the address isn't on that brand's domain |
| `DISPLAY_NAME_OBFUSCATED` | Medium | The display name hides invisible characters inside a word, or mixes in lookalike letters, as in `PаyPal` with a Cyrillic `а` |
| `REPLY_TO_MISMATCH` | Medium | Replies go to a different domain than From |
| `RETURN_PATH_MISMATCH` | Low | Bounces go to a different domain than From. Bulk mailers do this too, so it only adds to other findings |
| `SENDER_DEFAULT_TENANT_DOMAIN` | High | From is on `*.onmicrosoft.com`, the default domain of a new Microsoft 365 tenant |
| `SENDER_DOMAIN_UNRELATED` | High or Low | The mail has a link, and the sender's domain appears nowhere in it: not in the sender's name, the subject, the text or any link. Low for a plain note, a mailbox such as `bob@` from Bob Lee, links only to the site of the sender's name, or mail only to colleagues on the same domain when DMARC passed. Free mailboxes and full-name addresses such as `bob.lee@` are skipped. Points from `DISPLAY_NAME_BRAND_MISMATCH` and `SENDER_DEFAULT_TENANT_DOMAIN` count toward it |
| `SENDER_DOMAIN_NO_TLD` | High or Low | The From or Reply-To domain is a single label, as in `no-reply@mailer`. High for a From when the mail has a link to a public site outside the recipient's own company |
| `SENDER_ADDRESS_UNREADABLE` | High | From is missing or holds no address that can be read, as in `Blast <>`, and the mail has such a link |
| `FREE_MAILBOX_ORGANIZATION` | Medium | The sender's name claims a bank, a listed brand or a case number, but the address is a free mailbox such as Gmail with none of the name in it |
| `RECIPIENT_NOT_SHOWN` | Medium | To and Cc show no address, as in `undisclosed-recipients:;`. Points from the SPF and DKIM findings, `AUTH_SENDER_UNVERIFIED` and `SENDER_DOMAIN_NO_SPF` count toward it, because small clubs often have a weak setup too |
| `AUTH_DMARC_FAIL` | High (25) | Your trusted server says `dmarc=fail` |
| `AUTH_SPF_FAIL`, `AUTH_DKIM_FAIL` | Medium | Your trusted server says SPF failed or soft-failed, or DKIM failed |
| `AUTH_SENDER_UNVERIFIED` | Medium (15) or Low | Your trusted server found nothing that backs up the From domain: SPF and DKIM didn't pass for it, and it says `dmarc=none`. Quiet when a check of that domain couldn't be made. Low when another domain's DKIM passed. Points from `AUTH_SPF_FAIL`, `AUTH_DKIM_FAIL` and `SENDER_DOMAIN_NO_SPF` count toward it, so one problem isn't scored twice |
| `AUTH_RESULTS_UNTRUSTED` | Info | An Authentication-Results header isn't from the trusted server, so it is shown but ignored |
| `AUTH_RESULTS_MISSING` | Info | There is no Authentication-Results header |

### Sender DNS

Only the From and Reply-To domains are looked up.

| Rule | Severity | Fires when |
|---|---|---|
| `SENDER_DOMAIN_NXDOMAIN` | High (30) | The domain has no mail server (MX), address or TXT records |
| `SENDER_DOMAIN_NO_MX` | High or Medium | The domain has no MX record. Medium if it has an address record |
| `SENDER_DOMAIN_NO_SPF` | Medium | The domain has no SPF record |
| `DNS_LOOKUP_FAILED` | Info | A domain could not be fully checked |

Companies often send from a subdomain with no records of its own, such as `news.example.com`. `SENDER_DOMAIN_NXDOMAIN` and `SENDER_DOMAIN_NO_MX` are dropped for a From subdomain when your trusted server says DMARC passed for it and `example.com` has an MX record. A subdomain with no records at all then gets no DNS finding.

### Links

| Rule | Severity | Fires when |
|---|---|---|
| `LINK_TEXT_MISMATCH` | High (25) or Low | The link text names one site and the link goes to another |
| `URL_LOOKALIKE_DOMAIN` | High (25) | The domain is one character away from a brand's, as in `paypa1.com`, or spells it with letters from another alphabet |
| `URL_IP_HOST` | High | The link goes to an IP address, in any form a browser accepts |
| `URL_BRAND_IN_UNRELATED_DOMAIN` | Medium | A brand's name is in the host, but the domain isn't the brand's |
| `URL_CREDENTIALS_IN_URL` | Medium | There is a username before `@`, as in `https://paypal.com@evil.example` |
| `URL_PUNYCODE` | Medium or Low | The host uses international characters. Low on the sender's own domain when DMARC passed for it, unless it looks like a listed brand |
| `URL_SHORTENER` | Low | The link goes through one of 10 URL shorteners |

- **`LINK_TEXT_MISMATCH` is Low** when your trusted server says DMARC passed for the sender, the text names no listed brand, and the link goes to the sender's own domain or a known click tracker, such as Mailchimp's or Mimecast's.
- **Outlook Safe Links, Symantec ClickTime and Proofpoint URL Defense** links are judged by where they send the click.
- **Hosts and link text** are read as a browser shows them, so invisible characters, fullwidth letters and a brand's domain split across HTML blocks don't hide it.

### Wording

The subject and text are read in English, German, Portuguese and French, past hidden characters and lookalike letters. Wording is easy to change, so it is never enough alone: `CRYPTO_LURE` also needs a sender who doesn't fit.

| Rule | Severity | Fires when |
|---|---|---|
| `PRESSURE_WORDING` | Low | A threat or deadline ("will be suspended") is close to a request ("verify your") |
| `MONEY_OFFER` | Medium | A mail with no link offers a sum of a million or more with a word such as "inheritance", or has three such words |
| `CRYPTO_LURE` | High or Low | The text wants something done with the reader's crypto (a recovery phrase, "verify your wallet", or "airdrop" close to "claim"), and the sender's name fits neither its domain nor the part before the `@`. Low when there is no link or attachment to open. Points from `SENDER_DOMAIN_UNRELATED`, `DISPLAY_NAME_BRAND_MISMATCH` and `FREE_MAILBOX_ORGANIZATION` count toward it |

### Attachments

Only the file name and first bytes are read, except for an attached email, which is analyzed like the one around it.

| Rule | Severity | Fires when |
|---|---|---|
| `ATTACHMENT_DOUBLE_EXTENSION` | High (30) | A document extension hides an executable one, as in `invoice.pdf.exe` |
| `ATTACHMENT_RISKY_TYPE` | High or Medium | High for programs, scripts, archives, disk images and macro-enabled Office files. Medium for HTML and OneNote |
| `ATTACHMENT_CONTENT_MISMATCH` | High or Medium | The first bytes contradict the extension. High if the file is really a program |

### Notes about the report itself

| ID | Severity | Means |
|---|---|---|
| `PARSE_ERROR` | Info | Part of the email didn't parse cleanly or was cut, so rules may have missed something |
| `ATTACHED_EMAIL` | Info | Another email is attached. Gives both scores, and says which of the two counts. Findings from the other one start with `outer email:` or `attached email:` and have 0 points |
| `ATTACHED_EMAIL_SKIPPED` | Info | An attached email was not analyzed: there were several, it was inside another attached one, it is an Outlook `.msg`, or it couldn't be read |
| `FINDINGS_TRUNCATED` | Info | One rule had more than 20 findings, and the rest were left out |

**The 42 listed brands:** PayPal, Microsoft, Apple, Amazon, Google, Netflix, DocuSign, DHL, FedEx, UPS, Chase, Bank of America, Wells Fargo, LinkedIn, Dropbox, Crypto.com, Correios, Bradesco, Ledger, Trust Wallet, MetaMask, Mercado Pago, Detran, Receita Federal, Coinbase, Binance, OpenSea, Trezor, Ripple, Nubank, Banco do Brasil, Itaú, Lidl, ADAC, AOK, McAfee, Costco, Walmart, Home Depot, Harbor Freight, Temu and AARP. "Ledger", "Ripple" and "McAfee" are also ordinary words or names, so on their own they count only when the mail is about the brand.

## How it works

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

- **Only the job ID goes on the queue.** The client streams the email to the API in 64 KB chunks, and the email stays in Redis under its own key.
- **A crashed worker doesn't lose the job.** Workers acknowledge a job only after recording its outcome. Otherwise another worker takes it over after about 60 to 90 s and starts again. After 3 failed starts it goes to a dead-letter stream. See the [failure model](docs/queue-failure-model.md) and the [crash demo](docs/crash-demo.md).
- **The queue has a limit.** At 10,000 waiting or running jobs, the API refuses new emails. `submit-dir` waits and retries; `submit` prints the message and exits.
- **Authentication results are believed only from your server.** Anyone can write an `Authentication-Results` header. A failure counts from any trusted header. A DMARC pass, which removes or lowers findings, counts only from the topmost one, because a lower one may be the sender's.

The reasons behind these choices are in [design decisions](docs/design-decisions.md).

## Security notes

<!-- Only claims the code or CI backs up. Gaps go under Known limitations. -->
- **The worker's only lookups are DNS queries for sender domains.** It never resolves a link's hostname, because that could tell an attacker who opened the mail. CI fails if worker code imports `net/http`, which guards against mistakes but is not a sandbox.
- **It is for local use only.** The API has no TLS or login, and Redis has no password. Compose publishes both on `127.0.0.1` only.
- **Stored mail is sensitive.** Redis holds the whole email and its report for 7 days by default. `make down` deletes them.
- **Terminal output is escaped**, so an email can't send control codes to your terminal. `--json` output and service logs are not.
- **The images are minimal.** They have no shell and run as a non-root user, which CI checks.
- **Real mail stays out of the repository.** `samples/real/` is gitignored, and the Docker build takes only Go source and module files.

## Known limitations

The ones most likely to matter. [Known limitations in detail](docs/known-limitations.md) has the rest, mostly ways to disguise a link or name that still work.

**Phishing it misses**
- Wording adds only 5 or 10 points, so a text-only scam such as invoice fraud can still score `CLEAN`.
- Brands outside the list of 42 are not recognized.
- Several emails attached to one, or an email inside an attached one, are not analyzed. The report says so in an Info note, but the verdict can still be `CLEAN`.
- An attacker whose own domain passes DMARC can show an unlisted brand, such as Spotify, in a link's text and get 5 points instead of 25.

**Legitimate mail it flags**
- Small businesses and newsletters that send through a mailing service, even when they pass SPF, DKIM and DMARC. A Reply-To on their own domain and a sending subdomain with no SPF or MX record add up.
- Bounces from a Microsoft 365 tenant's `postmaster@<tenant>.onmicrosoft.com` look like a new tenant.
- A sender whose domain has no MX or address record is `SUSPICIOUS` on that alone, unless the subdomain exception applies.

**Running it**
- The DNS rules trust the resolver. If it answers "not found" for everything, every email gets `SENDER_DOMAIN_NXDOMAIN`.
- The API is plaintext and unauthenticated, with gRPC reflection on.
- The API reports healthy even if Redis goes away after startup, and the workers have no health check.
- If the API stores an email but then fails to queue it, the job says `QUEUED` until it expires.
- The client's progress display polls every 500 ms rather than using pub/sub.

**Not built, on purpose:** report history beyond Redis, TLS and login, reputation or sandbox lookups (no email data goes to third parties), a web UI and Kubernetes.

## Testing

```bash
make test               # unit tests, with Redis faked in memory
make e2e                # client, API, worker and a throwaway Redis; needs Docker, jq and real DNS
make test-integration   # needs Redis on localhost:6379; flushes databases 13, 14 and 15 only
```

Unit tests cover parsing, every rule, scoring, and the queue's acknowledge and reclaim decisions. Golden tests compare the full report for each sample with a saved copy. CI runs the unit, integration and end-to-end tests on every pull request, with the race detector on.

## More documentation

- [Changelog](CHANGELOG.md): what changed in each version
- [Design decisions](docs/design-decisions.md): why it is built this way
- [Known limitations in detail](docs/known-limitations.md): known gaps and false alarms
- [Queue failure model](docs/queue-failure-model.md) and [crash demo](docs/crash-demo.md): what happens when a worker dies
- [Testing](docs/TESTING.md): what each test covers, plus fuzzing and corpus runs
- [Reviews](docs/review/): past code reviews

## License

MIT. See [LICENSE](LICENSE).
