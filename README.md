# PhishCheck

<!-- Shows the latest CI result on main; clicking it opens the run history -->
[![ci](https://github.com/AidanL23/phishcheck/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/AidanL23/phishcheck/actions/workflows/ci.yml)

PhishCheck automates the first five minutes of a SOC phishing ticket. Give it a suspicious `.eml` file and it returns the header, link, attachment and sender-domain findings with their evidence, a score where every point traces to a finding, and a verdict: clean, suspicious or likely phishing. It never fetches a link or opens an attachment. It is a triage aid, not a mail filter: on 12,863 real phishing emails, 55% still scored `CLEAN` (see [Known limitations](#known-limitations)).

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
%% Arrows show where data goes
flowchart LR
  CLI["phishcheck CLI"]
  API["API (gRPC)"]
  R[("Redis")]
  W["Workers x2"]
  DNS["DNS resolver"]

  CLI -->|"SubmitEmail (client stream)"| API
  CLI -->|"WatchReport, GetReport"| API
  %% XADD is last, so a worker never sees a job ID before its email exists
  API -->|"store email and job, then XADD job ID"| R
  R -->|"job state and report"| API
  R -->|"XREADGROUP or XAUTOCLAIM"| W
  W -->|"report, job state, XACK"| R
  W -->|"dead-letter after 3 attempts"| R
  %% Only sender domains are looked up; link hostnames are never resolved
  W -->|"sender domains only"| DNS
```

## Status

**Day 7 of 7: the worker parses every email, runs the header, link, attachment and sender-domain DNS rules, and returns a score and a verdict. The API, two workers and Redis run in Docker with Compose.** The report lists each finding with its evidence and points, the unique URLs, the attachments' metadata and the Received chain. The detection rules are a first pass: on a corpus of real phishing emails more than half still score `CLEAN` (see Known limitations).

What works today:

- **CLI** (`cmd/phishcheck`): `submit` streams an .eml in 64 KB chunks and checks the server's SHA-256 against its own. `--wait` follows the job to the end and prints a timeline: when it was queued, each worker that started it (with the attempt number), and when it finished. `report` prints a report as text or `--json`. `submit-dir` uploads a whole folder and shows a table of results. Anything taken from an email is escaped before it reaches the terminal.
- **API** (`cmd/api`): a gRPC server with `SubmitEmail`, `GetReport` and `WatchReport`. It enforces a size cap (25 MB by default), a filename cap and an upload timeout, and shuts down gracefully.
- **Queue and store** (Redis): the job ID goes on a Redis Stream read by a consumer group. The email, job state and report each live under their own key, and every key has a TTL.
- **Worker** (`cmd/worker`): reads a job, marks it RUNNING, analyzes the email and writes the report, then marks it DONE (or FAILED with the reason), and acks. Each job has a 50 s timeout, and a panic is recovered instead of killing the worker. On SIGTERM it finishes the job in hand before exiting. Logs are one JSON object per line.
- **Docker** (`Dockerfile`, `deploy/docker-compose.yml`): the API and worker images are distroless, with no shell, and run as a non-root user. The API checks its own health with `/api -healthcheck`, and Compose starts the API and workers only once Redis is healthy.
- **Crash recovery**: every 30 s each worker runs `XAUTOCLAIM` and takes over any job left pending for more than 60 s, so a job whose worker died is finished by another one. The job hash counts attempts; after 3, the job is marked FAILED and moved to the `phishcheck:jobs:dead` stream instead of retrying forever. [docs/queue-failure-model.md](docs/queue-failure-model.md) explains the failure model.
- **Parser** (`internal/email`): turns the raw .eml into a `Message`, which is all the rules ever see. MIME is handled by [enmime](https://github.com/jhillyerd/enmime), capped at 500 parts. The parser extracts:
  - From and Reply-To, each with its registered domain from the Public Suffix List (`mail.paypal.com` and `paypal.com` match; `paypal.com.evil.net` doesn't)
  - the decoded Subject and the text and HTML bodies
  - the Received chain, one hop per header with from, by, protocol, IP, date and the raw header (at most 100 hops)
  - each Authentication-Results header's SPF, DKIM and DMARC results
  - attachment metadata: filename, content type, size, SHA-256 and the first 8 bytes. The content itself is discarded.
  - every link, from `<a>`, `<form>`, `<img>` and `<iframe>` and from bare URLs in the text, with the host read the way a browser would read it (at most 1000 links)

  A malformed header is recorded as a parse error rather than failing the email, and every string in the `Message` is valid UTF-8. On a corpus of 12,865 real phishing emails, none failed to parse.
- **Rules** (`internal/rules`): `analyze.Run` runs every rule, drops findings that share the same rule ID and evidence, keeps at most 20 findings per rule (with an Info note when it drops some), scores what is left, and fills in the report.

  | Rule | Severity | Fires when |
  |---|---|---|
  | `REPLY_TO_MISMATCH` | Medium | A Reply-To's registered domain differs from From's |
  | `DISPLAY_NAME_EMBEDDED_ADDRESS` | High | The display name holds an address from another domain, as in `"john@paypal.com" <x@evil.net>` |
  | `DISPLAY_NAME_BRAND_MISMATCH` | Medium | The display name names one of 15 brands, and the address isn't one of that brand's domains |
  | `AUTH_DMARC_FAIL` | High | A trusted Authentication-Results header says `dmarc=fail` |
  | `AUTH_SPF_FAIL` | Medium | A trusted header says `spf=fail` or `softfail` |
  | `AUTH_DKIM_FAIL` | Medium | A trusted header says `dkim=fail` |
  | `AUTH_RESULTS_UNTRUSTED` | Info | A header isn't from the trusted server; its claims are shown but ignored |
  | `AUTH_RESULTS_MISSING` | Info | The email has no Authentication-Results header |
  | `PARSE_ERROR` | Info | Part of the email didn't parse cleanly. The first 20 are listed, then a count of the rest. |

  Link rules look only at what is written in the email. Nothing is fetched or resolved.

  | Rule | Severity | Fires when |
  |---|---|---|
  | `LINK_TEXT_MISMATCH` | High | A link's text names one site and the link goes to another. Outlook Safe Links and Symantec ClickTime links are read through to their destination first, so text naming either site is fine |
  | `URL_IP_HOST` | High | The host is an IP address, including decimal, hex, octal and short forms |
  | `URL_LOOKALIKE_DOMAIN` | High | The domain is one character away from a brand's domain, as in `paypa1.com` |
  | `URL_CREDENTIALS_IN_URL` | Medium | There is a username before `@`, as in `http://paypal.com@evil.net/` |
  | `URL_PUNYCODE` | Medium | The host uses international characters |
  | `URL_BRAND_IN_UNRELATED_DOMAIN` | Medium | A brand name is in the host, but the domain isn't the brand's |
  | `URL_SHORTENER` | Low | The link goes through one of 10 URL shorteners |

  DNS rules look up only the From and Reply-To domains (at most 3 distinct domains, 3 lookups each), never a hostname found in a link, so a per-recipient link name can't tell an attacker who opened the mail. The lookups go through a `Resolver` interface; tests use a fake.

  | Rule | Severity | Fires when |
  |---|---|---|
  | `SENDER_DOMAIN_NXDOMAIN` | High | MX, address and TXT lookups for the domain all come back "not found" |
  | `SENDER_DOMAIN_NO_MX` | Medium or High | There is no MX record (High if there is no address record either, so the domain can't receive mail) |
  | `SENDER_DOMAIN_NO_SPF` | Medium | There is no `v=spf1` TXT record |
  | `DNS_LOOKUP_FAILED` | Info | A lookup timed out or failed, the name can't be a DNS name, or some Reply-To domains were left unchecked. It never scores, because a flaky resolver is not evidence. |

  Attachment rules look at the filename and the first bytes. Attachments are never opened or extracted.

  | Rule | Severity | Fires when |
  |---|---|---|
  | `ATTACHMENT_RISKY_TYPE` | High or Medium | The extension can run code or hide a payload (`.exe`, `.docm`, `.zip`; Medium for `.html`, `.htm`, `.one`) |
  | `ATTACHMENT_DOUBLE_EXTENSION` | High | A document extension hides an executable one, as in `invoice.pdf.exe` |
  | `ATTACHMENT_CONTENT_MISMATCH` | High or Medium | The first bytes contradict the extension (High if they are an executable) |

  An Authentication-Results header is trusted only when its authserv-id matches `PHISHCHECK_TRUSTED_AUTHSERV`. Where it sits in the email doesn't matter. If the setting is empty, no header is trusted, and a header with no authserv-id is never trusted.

**Scoring.** A finding is worth 20 points if High, 10 if Medium, 5 if Low and 0 if Info. Six rules count for more: `ATTACHMENT_DOUBLE_EXTENSION` and `SENDER_DOMAIN_NXDOMAIN` 30, and `AUTH_DMARC_FAIL`, `DISPLAY_NAME_EMBEDDED_ADDRESS`, `LINK_TEXT_MISMATCH` and `URL_LOOKALIKE_DOMAIN` 25. One rule adds at most twice its weight however often it fires, so 40 shortened links don't make a phishing verdict by themselves. The score is the sum: under 20 is `CLEAN`, 20 to 49 `SUSPICIOUS`, 50 and up `LIKELY_PHISHING`. The weights are in `internal/rules/scoring.go`; every point in a report belongs to one finding.

Next: Day 7 finishes the README and tags a release.

## Run it locally

Needs Go and Docker.

The whole stack in Docker (Redis, the API and two workers):

```bash
make up                      # builds the images; API on 127.0.0.1:50051, Redis on 127.0.0.1:6379
go run ./cmd/phishcheck submit samples/synthetic/clean.eml --wait
```

`make down` stops the stack and deletes Redis's data.

For a faster loop while editing Go, run only Redis in Docker and the API and worker with `go run`. `make up` would hold port 50051 and its workers would take your jobs, so don't run both:

```bash
docker compose -f deploy/docker-compose.yml up -d redis
go run ./cmd/api             # terminal 1
go run ./cmd/worker          # terminal 2
go run ./cmd/phishcheck submit samples/synthetic/clean.eml --wait
```

Settings come from environment variables: `REDIS_ADDR`, `PHISHCHECK_GRPC_ADDR`, `PHISHCHECK_MAX_EMAIL_BYTES`, `PHISHCHECK_TTL`, `PHISHCHECK_TRUSTED_AUTHSERV` and others; see `internal/config`. Set `PHISHCHECK_TRUSTED_AUTHSERV` to the authserv-id your receiving mail server writes, for example `mx.example.com`. `PHISHCHECK_DEBUG_SLEEP`, `PHISHCHECK_DEBUG_PANIC` and `PHISHCHECK_RECLAIM_IDLE` exist only for the crash and dead-letter demos; leave them unset. `PHISHCHECK_DNS_TIMEOUT` (default 3 s) is the limit for each DNS lookup; the worker refuses to start with 5.5 s or more, because a dead resolver could then use up the whole 50 s job timeout. The CLI dials `PHISHCHECK_ADDR` (default `localhost:50051`).

## Testing

```bash
make test                    # unit tests, Redis faked in memory (~11 s)
make e2e                     # whole slice against a throwaway Redis container (~12 s; needs Docker and jq)
make test-integration        # real Redis on localhost:6379: the whole pipeline through the gRPC client, plus the queue claim test
go test -run '^$' -fuzz '^FuzzParse$' -fuzztime 60s ./internal/email   # fuzz the parser
go test -tags real -run '^TestParseCorpus$' -v ./internal/email        # parse every email under samples/real/
```

Sample tests use the synthetic emails in `samples/synthetic/`, and golden tests compare the full report for each one with a saved copy in `internal/analyze/testdata/golden/` (`-update` rewrites them). The corpus test needs a local clone of [rf-peixoto/phishing_pot](https://github.com/rf-peixoto/phishing_pot) in `samples/real/`. Real emails are gitignored and never committed.

CI runs on every pull request, with the race detector on in the unit, integration (against a Redis service container) and end-to-end tests. It also checks that the generated protobuf code is current, and fails if anything under `internal/` or `cmd/worker/` imports `net/http`. [docs/TESTING.md](docs/TESTING.md) describes what each layer covers. [docs/review/CHECKLIST.md](docs/review/CHECKLIST.md) is the checklist for the review at the end of each day.

## Known limitations

- **Some links get past the rules.** An IPv6 address in a plain-text URL is cut short. 1000 different links placed first push later ones past the cap. `<area>`, `<base>` and meta refresh links aren't extracted. Fullwidth digits can hide an IP address, `http:host` without slashes gets no host, and a domain split across two nested links isn't compared.
- **Some rules over-report.** Links rewritten by Proofpoint URL Defense still trigger `LINK_TEXT_MISMATCH`; Outlook Safe Links and Symantec ClickTime links are unwrapped first. Details on the link and rule gaps are in the [Day 4 review](docs/review/2026-12-04-day4.md).
- **Many phishing emails score `CLEAN`.** On 12,863 emails from phishing_pot, 55% came out `CLEAN`, 33% `SUSPICIOUS` and 12% `LIKELY_PHISHING`. Trusting the server's Authentication-Results header changed only 38 of those verdicts. Known gaps include invisible characters and lookalike letters in display names, a brand in the display name that the sender domain doesn't match, senders with no TLD, `*.onmicrosoft.com` senders and a Return-Path that differs from From; see the open GitHub issues. The verdict thresholds are not a measured detection rate, and there is no legitimate-mail corpus yet, so false positives are not measured either.
- **The DNS rules trust the resolver.** If the worker's resolver answers "not found" for every name, every email gets `SENDER_DOMAIN_NXDOMAIN`. A legitimate sender whose exact domain has no MX or address record scores 20 on its own, which is `SUSPICIOUS`. A domain whose name servers drop queries gets only an Info note, so it avoids these findings. The lookups hit real DNS, so `make e2e` needs network access.
- **Trusting Authentication-Results depends on your mail server.** It's only safe if the server named in `PHISHCHECK_TRUSTED_AUTHSERV` strips incoming Authentication-Results headers that carry its own authserv-id (RFC 8601 §5). If it doesn't, an attacker can add a header with that ID claiming `pass`.
- **Lookalike letters get past the display-name brand check.** Fullwidth letters and zero-width characters are normalized, but `PаyPal` spelled with a Cyrillic `а` isn't caught. (In link hosts, the punycode and lookalike rules do catch it.)
- **Plaintext and unauthenticated.** The API listens without TLS or auth, and gRPC reflection is on. It's meant for a local machine only.
- **A failed enqueue strands a job.** If the email and job hash are written but the XADD fails, the job says QUEUED with nothing on the stream. No worker will ever pick it up; it disappears when its TTL expires.
- **A pending job can be trimmed away.** The jobs stream is capped at about 10,000 entries. If the cap trims a job that is still pending, Redis drops it, and reclaim can only log it as lost. The job hash stays RUNNING or QUEUED, and `submit --wait` on it never gets a report: it runs until its `--timeout` and exits with an error.
- **Recovery is slow by design.** A crashed worker's job waits up to about 90 s (60 s idle plus one 30 s reclaim tick) before another worker picks it up.
- **WatchReport polls.** It re-reads the job hash every 500 ms rather than using pub/sub. That's fine at this scale.
