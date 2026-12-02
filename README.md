# PhishCheck

Submit a suspicious .eml file through a CLI. A worker analyzes it and returns a report with findings, a score, and a verdict (clean, suspicious, likely phishing). It automates the first five minutes of a SOC phishing ticket.

## Status

**Day 3 of 7: the email parser and the first header rules are built, but the worker doesn't use them yet.** Every submitted email still comes back `CLEAN` with score 0. The parser and rules run only in tests until Day 5, when the worker switches to the real analysis and scoring.

What works today:

- **CLI** (`cmd/phishcheck`): `submit` streams an .eml in 64 KB chunks and checks the server's SHA-256 against its own. `--wait` follows the job to the end and prints a timeline: when it was queued, each worker that started it (with the attempt number), and when it finished. `report` prints a report as text or `--json`. `submit-dir` uploads a whole folder and shows a table of results. Anything taken from an email is escaped before it reaches the terminal.
- **API** (`cmd/api`): a gRPC server with `SubmitEmail`, `GetReport` and `WatchReport`. It enforces a size cap (25 MB by default), a filename cap and an upload timeout, and shuts down gracefully.
- **Queue and store** (Redis): the job ID goes on a Redis Stream read by a consumer group. The email, job state and report each live under their own key, and every key has a TTL.
- **Worker** (`cmd/worker`): reads a job, marks it RUNNING, writes the stub report, then marks it DONE (or FAILED with the reason), and acks. Each job has a 50 s timeout, and a panic is recovered instead of killing the worker. On SIGTERM it finishes the job in hand before exiting. Logs are one JSON object per line.
- **Crash recovery**: every 30 s each worker runs `XAUTOCLAIM` and takes over any job left pending for more than 60 s, so a job whose worker died is finished by another one. The job hash counts attempts; after 3, the job is marked FAILED and moved to the `phishcheck:jobs:dead` stream instead of retrying forever. [docs/queue-failure-model.md](docs/queue-failure-model.md) explains the failure model.
- **Parser** (`internal/email`): turns the raw .eml into a `Message`, which is all the rules ever see. MIME is handled by [enmime](https://github.com/jhillyerd/enmime), capped at 500 parts. The parser extracts:
  - From and Reply-To, each with its registered domain from the Public Suffix List (`mail.paypal.com` and `paypal.com` match; `paypal.com.evil.net` doesn't)
  - the decoded Subject and the text and HTML bodies
  - the Received chain, one hop per header with from, by, protocol, IP, date and the raw header (at most 100 hops)
  - each Authentication-Results header's SPF, DKIM and DMARC results
  - attachment metadata: filename, content type, size, SHA-256 and the first 8 bytes. The content itself is discarded.

  A malformed header is recorded as a parse error rather than failing the email, and every string in the `Message` is valid UTF-8. On a corpus of 12,865 real phishing emails, none failed to parse.
- **Header rules** (`internal/rules`): `analyze.Run` runs every rule and drops findings that share the same rule ID and evidence.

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

  An Authentication-Results header is trusted only when its authserv-id matches `PHISHCHECK_TRUSTED_AUTHSERV`. Where it sits in the email doesn't matter. If the setting is empty, no header is trusted, and a header with no authserv-id is never trusted.

Next: Day 4 adds link and attachment rules.

## Run it locally

Needs Go and Docker.

```bash
make up                      # Redis in Docker, on 127.0.0.1:6379
go run ./cmd/api             # terminal 1
go run ./cmd/worker          # terminal 2
go run ./cmd/phishcheck submit samples/synthetic/clean.eml --wait
```

`make down` stops Redis and deletes its data.

Settings come from environment variables: `REDIS_ADDR`, `PHISHCHECK_GRPC_ADDR`, `PHISHCHECK_MAX_EMAIL_BYTES`, `PHISHCHECK_TTL`, `PHISHCHECK_TRUSTED_AUTHSERV` and others; see `internal/config`. Set `PHISHCHECK_TRUSTED_AUTHSERV` to the authserv-id your receiving mail server writes, for example `mx.example.com`. `PHISHCHECK_DEBUG_SLEEP`, `PHISHCHECK_DEBUG_PANIC` and `PHISHCHECK_RECLAIM_IDLE` exist only for the crash and dead-letter demos; leave them unset. The CLI dials `PHISHCHECK_ADDR` (default `localhost:50051`).

## Testing

```bash
make test                    # unit tests, Redis faked in memory (~11 s)
make e2e                     # whole slice against a throwaway Redis container (~12 s; needs Docker and jq)
go test -run '^$' -fuzz '^FuzzParse$' -fuzztime 60s ./internal/email   # fuzz the parser
go test -tags real -run '^TestParseCorpus$' -v ./internal/email        # parse every email under samples/real/
```

Rule tests use the synthetic emails in `samples/synthetic/`. The corpus test needs a local clone of [rf-peixoto/phishing_pot](https://github.com/rf-peixoto/phishing_pot) in `samples/real/`. Real emails are gitignored and never committed.

CI runs `make test` and `make e2e` on every pull request, with the race detector on in the e2e job. [docs/TESTING.md](docs/TESTING.md) describes what each layer covers. [docs/review/CHECKLIST.md](docs/review/CHECKLIST.md) is the checklist for the review at the end of each day.

## Known limitations

- **Findings aren't in reports yet.** Until Day 5, the worker writes the stub report and never calls the parser or the rules.
- **Trusting Authentication-Results depends on your mail server.** It's only safe if the server named in `PHISHCHECK_TRUSTED_AUTHSERV` strips incoming Authentication-Results headers that carry its own authserv-id (RFC 8601 §5). If it doesn't, an attacker can add a header with that ID claiming `pass`.
- **Lookalike letters get past the brand check.** Fullwidth letters and zero-width characters are normalized, but `PаyPal` spelled with a Cyrillic `а` isn't caught.
- **Plaintext and unauthenticated.** The API listens without TLS or auth, and gRPC reflection is on. It's meant for a local machine only.
- **A failed enqueue strands a job.** If the email and job hash are written but the XADD fails, the job says QUEUED with nothing on the stream. No worker will ever pick it up; it disappears when its TTL expires.
- **A pending job can be trimmed away.** The jobs stream is capped at about 10,000 entries. If the cap trims a job that is still pending, Redis drops it, and reclaim can only log it as lost. The job hash stays RUNNING or QUEUED, and `submit --wait` on it never gets a report: it runs until its `--timeout` and exits with an error.
- **Recovery is slow by design.** A crashed worker's job waits up to about 90 s (60 s idle plus one 30 s reclaim tick) before another worker picks it up.
- **WatchReport polls.** It re-reads the job hash every 500 ms rather than using pub/sub. That's fine at this scale.
