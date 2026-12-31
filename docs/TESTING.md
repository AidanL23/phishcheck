# Testing

Three layers. Run the first two before every commit; the third is the review at the end of each day. Parser and rule tests are in [section 4](#4-days-3-and-4-parser-rules-and-analyze).

| Layer | Command | Needs | Time |
|---|---|---|---|
| Unit tests (no real Redis, no outside network) | `make test` | Go | ~11 s |
| End-to-end slice with a real Redis | `make e2e` | Go, Docker, jq | ~12 s |
| Code review against the fixed checklist | [review/CHECKLIST.md](review/CHECKLIST.md) | you | — |

Optional: `make fuzz` runs `FuzzClean` for 30 s. It does not run `FuzzParse` (see section 4). `go test` alone already runs both seed corpora.

## 1. Unit tests

No test here needs a real Redis. The `store`, `queue` and `worker` suites in section 3 use miniredis, an in-memory server. Where the code takes a gRPC client or stream, the test passes an in-memory fake. Where a function would reach Redis, the test passes a **nil** store or client: if the code under test touches it, the nil pointer panics and the test fails. That is how the tests prove "rejected before Redis". The one exception is the API's queue-full test, which needs a backlog to count and uses miniredis.

| Package | What is covered |
|---|---|
| `cmd/phishcheck` | `clean()`: a table of cases, a check of **every Unicode code point**, and a fuzz target. Also `enumName`, `parseInterspersed`, `rpcErr` (including `errors.Is(errUnreachable)`, and a ResourceExhausted with RetryInfo becoming the queue-full error), `submitRetry` (resends the whole file after each queue-full answer and says so once, doesn't retry other errors, stops when the context ends), `printSkipped` (names what `submit-dir` left out, `.msg` files first, cleaned and cut at 10), `emlFiles` (sorting, `.EML`, skips dirs and symlinks, glob characters in the dir name), `batchErr`, `printReport` (severity order, stable sort, caller's slice untouched, filename and evidence cleaned and truncated, nil timestamp, score-mismatch warning), `printJSON` (proto names, zero values present, exact bytes kept, no raw ESC), `printDirTable`, `runSubmitDir` cleaning the path inside error text. `submitFile` runs against a fake stream: sizes around the 64 KB boundary, filename on the first message only, buffers not reused after `Send`, empty file or directory never opens a stream, server abort mid-upload, integrity mismatch, stream context cancelled on an early return. `waitForReport`: DONE, FAILED (error cleaned), stream closed early, DONE with no report |
| `cmd/worker` | `nextStep` (a job already read is handled even once shutdown has started), `newWorkerID` format and randomness, `sleepCtx` (sleeps; returns at once on cancel), a warning when no mail server is trusted (#77), `redisLogger` emits one JSON line |
| `internal/api` | `isTerminal` (fails if a new `JobState` is added without a decision), `toStatus`, `normalizeJobID` (all 5 forms `uuid.Parse` accepts), `lookupJob`, `GetReport` and `WatchReport` reject non-UUIDs before Redis, `SubmitEmail` rejections (no data, over the cap, cap crossed mid-stream stops reading, client error passed through, filename over 255 bytes, none of them carrying RetryInfo), a full backlog rejected with ResourceExhausted and a 1 s RetryInfo before anything is written to Redis while one below the limit is accepted, the upload timeout (and that the receive goroutine exits afterwards), and a client hang-up returning Canceled rather than Internal |
| `internal/store` | key names and prefix, `New` refuses a TTL ≤ 0 |
| `internal/queue` | `Enqueue("")` refused before Redis |
| `internal/config` | defaults, overrides, bad values, **every** bad variable reported at once, a trusted server name with a stray `;` or spaces trimmed and one with `=`, a space, quotes, a header name or a second name refused (#77), `LogValue` never prints the password |
| `internal/email`, `internal/rules`, `internal/analyze` | see section 4 |
| `cmd/api` | `probeAddr`: a wildcard listen address (`:50051`, `0.0.0.0`, `[::]`) becomes loopback, an explicit host is kept, an address without a port is an error |

Not unit-tested on purpose: `cmd/api` `main` and `runHealthcheck`, which need a listening server; the e2e script covers both.

## 2. End-to-end: `scripts/e2e.sh`

This is the manual Day 1 run, written down. The script:

1. Builds `api`, `worker` and `phishcheck`, with `-race` when cgo and a C compiler are available (both CI and this WSL box have them).
2. Starts a **throwaway** `redis:7-alpine` container on `127.0.0.1:6390`, an API on `127.0.0.1:50061` with a 256 KiB cap, and one worker. It never touches the dev Redis on 6379 or an API on 50051. To change the ports, set `E2E_REDIS_PORT` and `E2E_API_PORT`.
3. Runs 62 checks, grouped:
   - **happy path**: `submit --wait` on `samples/synthetic/clean.eml`, then `report --json`. Checks the verdict, score, filename, that sha256 equals `sha256sum`, and the worker ID.
   - **Redis state**: the job hash is DONE with the right worker and the filename kept from QUEUED; email, job and report keys all have a TTL; nothing is left in the pending list (XACK happened) and the stream is empty (the entry was deleted with the ack).
   - **size cap**: exactly 256 KiB (4 chunks) is accepted and hashes the same; one byte over is rejected with the server's message and creates no job; an empty file is refused; a file named with ESC and CR prints only a cleaned path in `submit` and `submit-dir` errors.
   - **bad IDs**: a non-UUID, an unknown UUID, and an uppercase copy of a real ID (which must find the job and return the lowercase ID).
   - **worker failure paths**: a stream entry whose email doesn't exist ends FAILED, and `report` shows the reason. An entry with no `job_id` is acked, not left pending, and is logged as a WARN skip rather than a read error. Both leave the stream. The worker keeps going afterwards.
   - **submit-dir --wait**: 5 good files and 1 empty one. Checks the table rows, the exit code and the failure count, and that nothing is pending and the stream is empty. Under `-race`, this is the concurrent watcher path.
   - **logs**: every API and worker line is valid JSON, no password is logged, no `DATA RACE`.
   - **health probe**: `api -healthcheck` exits 0 while the API is serving and non-zero once it has stopped.
   - **shutdown**: SIGTERM makes both services exit 0 with their clean-stop log lines; afterwards the CLI reports "API unreachable".
4. Stops everything and removes the container. On failure it prints the last log lines and keeps the work directory.

CI runs it as the `e2e` job. CI also builds the `api` and `worker` Docker images and fails if either image's user is not `65532:65532` (non-root).

The worker calls `analyze.Run` here with the real resolver, so the DNS rules query live DNS for the sample sender domains.

The `test-integration` target (`go test -tags integration`) runs the Go-level Redis tests, including `internal/integration/pipeline_test.go`: the real API, a worker and a real Redis, with `lookalike.eml` submitted through the generated client and followed with `WatchReport` to a verdict. It uses Redis DB 14 and CI runs it with a Redis service container.

## 3. Day 2: store, queue and worker tests

What each test suite covers, how to run it, and what is still untested.
This feeds the README "Testing" section on Day 7 (§7.1, item 8).

### Running

```bash
go test ./...            # all unit tests, about 11 s
go test -short ./...     # skips the two tests that wait out the 5 s BLOCK
go test -race ./...      # what CI runs
scripts/e2e.sh           # end to end: real Redis, API, worker, CLI

# Integration: needs a real Redis. Uses DB 15 (store and queue), DB 14 (pipeline) and DB 13 (submit-dir) and flushes only those.
REDIS_ADDR=localhost:6379 go test -tags integration ./...
```

The unit tests need no Redis. They use `github.com/alicebob/miniredis/v2`,
an in-memory Redis that starts per test. Tests that depend on something
miniredis doesn't model sit behind `//go:build integration`, as §2.8 says.

### Suites

| Package | File | Covers |
| --- | --- | --- |
| `internal/store` | `store_redis_test.go` | Email, job and report round trips; the 7-day TTL on every key; the TTL refreshed on each job write; job state changes, `attempts` and timestamps; a retry clearing the previous error (§2.8) |
| `internal/queue` | `queue_redis_test.go` | Enqueue, read and ack; Ack and dead-letter deleting the entry, so the stream is empty afterwards; `Backlog` counting waiting and pending entries; the PEL; `EnsureGroup` running twice; malformed entries in Next and Claim; claiming only idle entries; dead-letter writes, the ack, and extra commands in the same transaction; Next ignoring cancel until the BLOCK ends (§2.7) (§2.8) |
| `internal/queue` | `claim_integration_test.go` | Real Redis only: a trimmed pending entry is reported by Claim; `OtherActiveConsumers` sees live consumers and drops quiet ones |
| `internal/worker` | `worker_test.go` | Handle's ack decision, every reclaim() case and its order, the timing budget, and the §2.4 and §2.5 "Done when" scenarios (below) |
| `cmd/phishcheck` | `submitdir_integration_test.go` | Real Redis only (DB 13): API with the backlog limit lowered to 2, a worker slowed to 200 ms a job, and `submit-dir --wait` on 8 files. Every file gets a report, the CLI says the queue was full, and the stream ends empty |
| `cmd/phishcheck` | `main_test.go` | Output sanitizing, report and JSON printing, 64 KB chunking, `submit-dir`, `--wait`, and the §2.6 timeline (`TestTimeline`: ms and s offsets, missed phases, the reclaim RUNNING line, dead-letter, clock skew) |
| `cmd/worker` | `main_test.go` | Worker ID format, backoff sleep, go-redis log adapter, the main loop's `nextStep` decision |
| `scripts/e2e.sh` | | `submit --wait` progress format (§2.6), worker exit on SIGTERM (§2.7) |

#### internal/worker

These tests exist because the worker holds the core Day 2 decisions: getting one wrong either
loses a job (acked too early) or retries it forever, and none of the other
tests would notice.

**Handle, one attempt, then ack or not:**

| Outcome | Expected | Test |
| --- | --- | --- |
| Success | DONE, report stored, acked | `TestHandleSuccessAcks` |
| Ordinary error (email expired) | FAILED with error, acked | `TestHandleErrorFailsAndAcks` |
| Panic | stays RUNNING with the error recorded, not acked | `TestHandlePanicLeavesPending` |
| Redis write failed | job untouched, not acked | `TestHandleRedisWriteFailureLeavesPending` |
| Timeout | FAILED with "timed out after …", acked | `TestHandleTimeoutFailsAndAcks` (timeout shortened to 100 ms through the unexported `jobTimeout` field) |

**reclaim, one claimed entry.** The `switch` is first-match, so the case
order is part of the logic. `TestReclaimCases` checks each case:

| Job state | Expected |
| --- | --- |
| hash missing | dead-lettered with attempts 0; hash not recreated |
| Redis read error | left pending |
| DONE (any attempts, even 3) | acked only; never rerun or dead-lettered |
| FAILED (any attempts, even 3) | acked only: a recorded ordinary failure, not a poison job |
| RUNNING, attempts 3 | FAILED, dead-lettered with the last error, acked, in one MULTI/EXEC |
| RUNNING or QUEUED, attempts under 3 | rerun through Handle |

FAILED can come before the attempts check because `giveUp` writes FAILED in
the same transaction as the dead-letter record and the XACK. It never leaves
a FAILED entry pending, so a pending FAILED entry always means "fail()
recorded it, then the XACK was lost".

**Timing budget.** `TestMaxHoldTimeBelowMinIdle` fails if `MaxHoldTime`
(reclaim's 2 s job read + `JobTimeout` 50 s + `FinishTimeout` 5 s = 57 s)
reaches `ReclaimMinIdle` (60 s). Past that, a second worker can claim an
entry the first is still finishing, and the job runs twice.

**End to end, no real waiting.** miniredis's clock is pinned with
`SetTime` and moved 61 s forward, so the real 60 s `ReclaimMinIdle` applies:

- `TestPanicThreeTimesIsDeadLettered` (§2.5): three panics give exactly one
  dead-letter entry, FAILED, attempts 3, and an empty PEL. A fourth pass adds
  nothing.
- `TestCrashedJobIsReclaimedByAnotherWorker` (§2.4): a job left RUNNING by a
  dead consumer is untouched before 60 s idle, then finished by the other
  worker with attempts 2 and that worker's ID on the report.

**Checked by breaking the code on purpose.** Each change below made at least
one test fail:
- moving the attempts check back above FAILED
- moving the attempts check above DONE
- dropping the FAILED write from `giveUp`
- acking panics
- making Claim ignore the trimmed list (caught by the integration test)

### Gaps and known limits

- **Going past the backlog limit is not tested under load.** The API checks
  the backlog before it writes, so many uploads at once can each pass the
  check and go a little over 10,000. `MAXLEN ~ 20000` is the backstop. If it
  ever trims a pending entry, Claim still reports it and reclaim logs it at
  Error ("pending job lost …"), but that job is lost. No test races uploads
  past the limit.
- **The panic-demo guard checks once, at startup.** A worker started after
  the panic worker isn't caught. A worker that stopped less than 60 s ago
  still counts as live, so the §2.5 demo needs a minute's wait after stopping
  the other workers.
- **The `kill -9` and dead-letter demos (§2.4, §2.5) are not in CI.** The
  worker tests cover the same logic on miniredis. See "Demo runs" below for
  the last manual run against real Redis.
- **`phishcheck report` does not show `attempts`.** `Report` has no attempts
  field. The count is on the job hash, in `JobStatus`, and on the `--wait`
  RUNNING line (`attempt 2`).

### Demo runs against real Redis

Last run 2026-11-22 against `redis:7-alpine`, binaries built from
`feat/queue-hardening`, following §2.4 and §2.5 as written. This run was
before the review fixes. The panic-demo guard has been checked on real Redis
since then: it refuses to start next to a live worker and starts normally
when there is none.

**§2.4 crash recovery: pass.** Worker A ran with `PHISHCHECK_DEBUG_SLEEP=45s`
and took the job, then got `kill -9` 3 s in. Worker B's reclaim loop finished
it 58 s after the kill (the guide's bound is 90 s). Job hash: DONE,
`attempts 2`, B's `worker_id`. Report `worker_id` is B. PEL empty afterwards.
`--wait` printed:

```text
QUEUED   0.0s
RUNNING  +1.4ms    (LAPTOP-KB519V12-f8c2)
RUNNING  +60.7s    (LAPTOP-KB519V12-b80c, attempt 2)
DONE     +60.7s
```

**§2.5 dead-letter: pass.** One worker ran alone with `PHISHCHECK_DEBUG_PANIC=1`
and `PHISHCHECK_RECLAIM_IDLE=5s`. `attempts` reached 2 at +29 s and 3 at +59 s,
and the job went FAILED at +89 s, one reclaim tick (`ReclaimEvery`, 30 s)
apart. `XLEN phishcheck:jobs:dead` was 1. The entry held `job_id`,
`stream_id`, `attempts 3`, the panic message and `dead_lettered_by`. The PEL
was empty afterwards. The worker logged 3 panics and stayed up, and
`submit --wait` exited non-zero with the panic reason.

**SIGTERM:** worker B, stopped between the two demos, exited 0.

### miniredis pitfalls

- **Don't simulate outages with SetError.** `miniredis.SetError` rejects
  commands only while it is set. go-redis gives up on a MULTI/EXEC after the
  first error reply. If the test then clears the error, miniredis runs the
  commands still in its buffer (`HINCRBY`, `EXPIRE`) outside the transaction.
  The write-failure test failed in about half of runs that way, with a
  half-applied transaction that real Redis can't produce. The worker tests use
  `m.Close()` and `m.Restart()` instead (the `outage` helper), and the client
  sets `MaxRetries: -1` so the test doesn't sit through retries.
- **Trimmed pending entries vanish silently.** Real Redis 7 reports them in
  XAUTOCLAIM's third element, but miniredis returns an empty list, so the
  trimmed-entry test is integration-only.
- **Consumer idle times aren't tracked for XREADGROUP.** miniredis reports -1
  ("always active"), and its consumer timestamps ignore `SetTime`. The
  `OtherActiveConsumers` test is integration-only.

## 4. Days 3 and 4: parser, rules and analyze

### Running

```bash
go test ./internal/email/ ./internal/rules/ ./internal/analyze/

# Parser fuzzing. Rerun after any change to parsing.
go test -run '^$' -fuzz=FuzzParse -fuzztime=5m ./internal/email/

# Real corpus (gitignored, so local only). Reads samples/real/, or PHISHCHECK_CORPUS.
go test -tags real ./internal/email/ -run TestParseCorpus -v -count=1 -timeout 30m

# Coverage of the parser and rules, counting the sample tests in analyze.
go test -coverpkg=./internal/email,./internal/rules -coverprofile=/tmp/cover.out \
  ./internal/email ./internal/rules ./internal/analyze
go tool cover -func=/tmp/cover.out
```

### Suites

| Test | Covers |
| --- | --- |
| `TestParseEverySample` | every `.eml` in `samples/synthetic/` parses with a From and no panic, with and without a trusted authserv-id |
| `TestParseAuthResults`, `TestParseTrustsByAuthservIDNotPosition` | Authentication-Results parsing; trust goes by authserv-id, not header order; an empty ID or config trusts nothing; `header.from` is kept with the dmarc result it belongs to, lowercased and unquoted, and a header with any DMARC result other than pass is marked `DMARCNotPass`, and one with a fail `DMARCFailed` |
| `TestParseDecodedNameInvalidUTF8`, `TestStringFieldsCoversEveryString` | every string in `Message` is cleaned to valid UTF-8, and no field is left off the list |
| `TestParseLongReplyToIsFast`, `TestParseReplyToLimit`, `TestParseReplyToLimitOtherSpelling`, `TestParseReplyToLimitAcrossHeaders`, `TestParseReplyToDroppedNoteComesFirst` | 40,000 Reply-To addresses parse in under a second (#45); past 50 addresses only those a rule could still score are kept, across every Reply-To header, whatever pads the list, also From's own domain in its `xn--` spelling (#73); the "addresses dropped" parse error comes first, so the PARSE_ERROR cap of 20 can't hide it |
| `TestParseDecodesQuotedName` | an encoded-word inside quotes is decoded in From and Reply-To, and a decoded comma doesn't split the address |
| `TestParseNameDecoding`, `TestParseKeepsQuotedLocalPart` | quoted, unquoted, mixed, split and doubly encoded names are decoded; an unknown charset outside quotes doesn't undo the words that decode, and the address is never decoded |
| `TestParseMalformedEncodedWords` | quoted or not, a word with an unknown charset or invalid base64 stays as written while the words around it decode, and base64 without its padding decodes in full (#43). An RFC 2231 language (`=?utf-8*en?Q?Pay?=`) is ignored, so the word still joins its neighbor. Q with a raw UTF-8 letter, which Go rejects, stays as written |
| `TestParsePassedDomains` | the domains SPF and DKIM passed for, as Microsoft, Google and OpenDKIM write them, with a null sender or a quoted local part (also with an escaped quote in it), an empty one for a pass that names no domain, and none for any result but pass (#69) |
| `TestSenderUnverified`, `TestScore` | `AUTH_SENDER_UNVERIFIED` is Medium when the trusted server says SPF, DKIM and DMARC back up nothing about the From domain, Low when another domain's DKIM passed, and quiet with any one condition missing: SPF or DKIM passed for the domain, a DMARC result other than none, no SPF, DKIM or DMARC result, a check of the domain that gave temperror (one of another domain doesn't count), a pass for a domain the header doesn't name, an untrusted header, or a sender with no registered domain. Only the topmost trusted header counts. It scores 15 or 5, less the points of the SPF, DKIM and no-SPF-record findings about the From domain (not a Reply-To's), and never lowers a score (#69) |
| `TestPlainLetters`, `TestSenderDomainUnrelated`, `TestSenderDomainUnrelatedOnHugeBody`, `TestSenderDomainUnrelatedOnHugeName` | `SENDER_DOMAIN_UNRELATED` is High when the sender's domain is nowhere in a mail with a link, also behind a gateway, with a form, an image map or an attached logo, with a link that only adds to the sender's name (`ledger-verify.com`), with one link among others to the site of the sender's name, with a brand's product as a full-name address (`ledgerlive@`), with a name of role words only, or with the domain only in markup, a comment or a style. Low for a plain note, one word of the name as the mailbox, or links only to the site of the sender's name, also in `xn--`. Quiet with the domain in the name (as one word, initials or without accents), subject, text (with spaces, entities or tags between, umlauts spelled out, or in one part of two), alt text, an address, a link's host or path (not its query) or an image, and for a full-name address, a mailbox provider in any country, no web link, a name or domain in another alphabet, a two-letter domain or an unreadable address. A domain under five letters counts only as a word of its own, or as its words in a row (`E.ON` for e-on.de). 4 MB of text is searched quickly, also accented or in Arabic, and so is a 6 MB name against 1,000 links (#70) |
| `TestQuotedAuthservIDIsNotTrusted` | a server name in quotes doesn't match the trusted one (#77) |
| `TestParseEncodedAuthResults` | an Authentication-Results header written wholly in encoded-words is read like a plain one: failures count from the trusted server, another server stays untrusted, and a pass is no proof. An encoded-word inside a plain header, which the sender can choose, or followed by plain text, is not decoded (#68) |
| `TestParseSpaceInAngleBrackets`, `TestParseNameWithoutAddress` | a space before `>` in From or Reply-To doesn't hide the address, and the parse error stays; one inside the address does. With no readable address the name is still kept, but text with an `@`, also inside an encoded-word, is no name (#68) |
| `TestParseUnbracketedAddress`, `TestParseBrokenReplyToList` | an address that is the last word, or after a `<` nothing closes, is read; one bad mailbox in a Reply-To list, or a list split by `;` or spaces, doesn't hide the other addresses, and gives one parse error; an address inside a quoted name or a comment counts only when none can be read outside them, and a quote or parenthesis nothing closes is plain text (#68) |
| `TestNameChecksWithoutAddress` | the brand and disguise rules fire on a name with no readable address, and an ordinary name stays quiet, as does a brand's own mail whose broken address still ends in the brand's domain; that domain after the address, in a comment or in the name doesn't count (#68) |
| `TestParseSkipsPlainTextFromHTML`, `TestDedupe` | enmime's HTML-only warning is dropped; ParseErrors are deduped |
| `TestParseAttachedEmail`, `TestParseAttachedEmailProvesNoPass`, `TestAttachedLoginResults` | one attached email is parsed, as `message/rfc822`, in base64, as an `.eml` sent as a plain file or as the whole body, in a digest, after blank lines or a byte order mark, with a stray boundary, beside a `.msg` and in a container named `.eml`, and in its login results a failure from the trusted server scores as it does alone, while a pass or another server's failure counts for nothing. Several, a second level, a `.msg`, a file that isn't an email and one over 500 parts are skipped with a reason (#75) |
| `TestStrayBoundary` | an attachment whose type has a `boundary` keeps its content, so its first bytes are checked, while a type cut to `multipart` still holds parts (#75) |
| `TestParseRejectsOtherFiles` | a `.msg`, a web page, a PDF, a zip and plain text are refused with a clear error; an email with one usual header, oddly written, is not (#75) |
| `TestForwardedSampleGetsItsOwnFindings`, `TestHarmlessAttachedEmailHidesNothing` | through `analyze.Run`, a forwarded sample has the score, findings and links it has alone; a harmless email attached to a phishing one doesn't lower its score; the note says which of the two the report is about (#75) |
| `TestDecoyKeepsOuterEvidence` | a decoy that scores higher, padded with 1,100 long links, doesn't push the outer email's link, file or findings out of the report, also those the rule cap left at 0 points; the report stays under 3 MB (#75) |
| `TestSkippedAttachedEmailIsReported`, `TestAttachedEmailSharesDNSBudget` | several attached emails give an Info note, and ordinary mail none; each lookup gets half the time when there are two emails (#75) |
| `FuzzParse` | no panic and valid UTF-8 on mutated input; seeded from the synthetic samples |
| `TestParseCorpus` (`-tags real`) | under 5% of real mail fails to parse |
| `TestURLsFromHTML` | the exact URL list from an HTML body: anchors, form, image, iframe, bare text, entities, dedupe by normalized form, comments and `<script>` ignored |
| `TestURLsFromTextAndHTML` | the exact URL list from a text part; a URL in both parts is returned once |
| `TestLinksSurviveDeepNesting` | HTML too deeply nested for `html.Parse` still yields its anchor (with text), form and bare URLs, skips `<script>`, and records a ParseError |
| `TestLinkCapKeepsAnchors` | the last anchor survives the 1000-link cap after 1000 images, 1000 `<area>` links, or 1000 repeats of one anchor |
| `TestLinkCapTextRepeats` | a bare URL after 1001 copies of another in a text body is still found |
| `TestTextProofpointV3` | in plain text, a Proofpoint v3 link runs to its end marker past `)`, `]`, quotes and angle brackets, and is unwrapped; with no end marker, one after a space, one too far away or another host, it is cut where any other link is, and a link inside the longer one is still found (#58) |
| `TestTextProofpointV3IsFast` | a body full of cut v3 links before one far end marker takes at most 5 times as long as the same body with no marker (it took 13) |
| `TestHostFromBrowserSpelledURL` | hrefs with tabs, newlines, control bytes, stray `%`, backslashes, escaped host letters or brackets before `@` get the Host a browser would, as do fullwidth and ideographic-dot hosts; an invalid host, or one that folds into a forbidden character, gets none |
| `TestNestedAnchorText` | a link inside another link keeps its own text; an `<a>` without `href` does not |
| `TestAnchorTextAtBlockTags` | anchor text gets a space at block tags (`div`, `td`, `br`), whatever their style, so `month.</div><div>Read` is not one word, while inline tags still join `pay<b>pal</b>.com`; the deep-nesting fallback gives the same text (#50). `Glued` has nothing at a block tag, nor the whitespace beside it (`www.payp</div><div>al.com`), and is empty for text with no block tag. A NUL in the text can't fake a block edge |
| `TestLinkRules` | exact severity and evidence for each link rule on one hand-built Link, including bracketed IPv6, decimal, hex, octal and short IPv4, and the must-not-fire hosts; a Safe Links wrapper around each host rule's target and ClickTime and Proofpoint ones around some, a username on the wrapper itself, crypto.com in another domain's host but not `my-crypto.com` or `learn-crypto.com.pages.dev`, a long destination, and wrappers that must be judged as written. Lookalikes of ledger.com and mercadopago.com but not Mercado Pago's Argentine site; a Correios name in another domain but not `rastreamento.correios.com.br` or `banco.bradesco` (#42). In link text, `3.9`, `$15.50`, `1.2.3`, `3.14159`, `R$ 1.234.567` and `01.11.2025` are not IPs, but `185.220.101.4` and four-part hex still are (#50). File names (`Q3 Backup.ZIP`, `README.md`, `main.py, deploy.sh`) are not sites, but a `.zip` or `.md` site with `https://`, `www.`, a path, a port or an `@` still is (#72). `bücher.de` and `xn--bcher-kva.de` are one site, while a Cyrillic lookalike of paypal.com, as text or link, is another (#73). A Hangul filler in link text reads as a gap, `cryptо.com` and `pаypаl.com` written with Cyrillic letters are lookalikes, as is `аррӏе.com` written all in Cyrillic, while `сосо.com` and `аррӏе.рф` aren't (review of PR #53), and `secure-crypto.com-login.net` and `secure-crypto.com.login-verify.net` name crypto.com (#44 and its review). A Detran name in another domain fires, even under gov.br, but not `www.detran.sp.gov.br` (#51) |
| `TestLinkTextSenderSite` | `LINK_TEXT_MISMATCH` is Low, with unchanged evidence, when the click (or a Safe Links destination) lands on the From domain and a trusted header says `dmarc=pass` for it; it stays High with no, untrusted or failed DMARC, a pass for another From domain or with no `header.from`, no From or an unknown From domain, a link to another site, or text naming a brand's own domain, a one-letter lookalike, a lookalike-alphabet or punycode spelling (also all in Cyrillic) or a brand-named host, also after an unrelated domain. A brand's other domain in mail from that brand stays Low; another brand stays High. A trusted header with no DMARC result below the pass keeps it Low, but a pass below one is no pass and stays High, since only the topmost trusted header can pass (a pass below an untrusted header still counts; an encoded pass is no proof, but takes nothing from a plain one above it); a trusted `dmarc=fail` beside it makes it High, and a brand after more own-site words than the cap is still seen, and more other sites than the cap is High, so they can't push a brand out of reach; each word counts once, so a filler reading the text twice doesn't halve the cap. A brand's own domain split anywhere across blocks is High there too. A trusted header with a pass for the sender and a fail for another From is no pass (#52 and its reviews) |
| `TestPunycodeSenderSite` | `URL_PUNYCODE` is Low on the sender's own international domain, in either spelling, when DMARC passes for it, and never silent. It stays Medium with no pass, on another site, for an international name, two names or a brand below the sender's domain (`xn--pypal-4ve.com.evil.net`, `paypa1.com.bücher.de`), with one ordinary name allowed (`shop.bücher.de`), and when the domain has a brand's name in lookalike or accented letters, also with a word added or run into it (#73) |
| `TestLinkTextGluedAtBlockTags` | a listed brand's own domain split across inline-styled divs or table cells, wherever the split is and even with a newline between the cells, still gives High `LINK_TEXT_MISMATCH` with the glued text as evidence. It does so on a verified sender's own link too, also after another site in the text, or in Cyrillic lookalikes. `pay` then `pal.com` on a link to pal.com is paypal.com. Quiet: another domain split the same way, the link's own domain cut anywhere or after a word or cell (`Step 1` then `paypal.com` on a link to paypal.com), and sentences, also when the next one starts in lowercase, names a brand as a TLD (`PayPal.` then `Secure`), is one capitalized word (`30s.` then `How?`), starts with a brand that has its own TLD (`shipped.` then `UPS`) or has a brand's domain inside the join (`follow-ups.` then `Complete` has `ups.com` in it). A partner named in 21 cells of a verified sender's own link stays Low (#50, #67) |
| `TestDomainWordsMatchesRegexp` | the hand-written scanner for domain-shaped words in link text finds exactly what the regexp it replaced found, on 200,000 random strings with letters and digits in several scripts, dots, hyphens, separators, a combining mark and invalid UTF-8; breaking out of it stops the scan |
| `TestClaimedSiteSkipsShortIPs` | every IP-shaped word that isn't a four-part address (`3.9`, `0xb9.0xdc`) is still rejected now that `claimedSite` parses only four-part ones |
| `TestIPHostGaps` | real message bodies through `email.Parse` and `URL_IP_HOST`: a bracketed IPv6 host in a text part (also after userinfo, and before a closing parenthesis), fullwidth digits, ideographic full stops, `http:host`, `https:/host` and `http:///host` without exactly two slashes, a bracketed IPv6 host with a zone ID, and `<area href>` |
| `TestFoldedLinkHost` | real message bodies through `email.Parse`: fullwidth and ideographic-dot hosts reach `URL_LOOKALIKE_DOMAIN` and `LINK_TEXT_MISMATCH` as the domain a browser opens |
| `TestFoldedIPEvidence` | `URL_IP_HOST` evidence spells out a fullwidth or ideographic-dot IP as written, and adds no note for a trailing dot |
| `TestInvisibleHostChars`, `TestIgnoredInHost` | soft hyphens, zero-width and other invisible characters (raw or percent-encoded) don't hide a host from the lookalike, shortener or IP rules; the list of them matches the IDNA library for every code point |
| `TestSenderDomainNoTLD` | `SENDER_DOMAIN_NO_TLD` fires for a single-label domain in From or Reply-To, and not for a normal domain, an IPv4 or IPv6 literal, or an unparsed From |
| `TestSenderWithoutDomain` | `SENDER_DOMAIN_NO_TLD` is High, and `SENDER_ADDRESS_UNREADABLE` fires, only with a link or form that leads to a public site outside the reader's company, also behind a gateway or when the link's site is added in Cc. A missing From counts, as do two addresses on different domains. Copiers and server alerts with intranet, IP, own-company or gateway-rewritten links stay Low; an Exchange `/O=` address, a From without a link and a Reply-To don't count (#71) |
| `TestParseRecipients`, `TestNoRecipient` | addresses in To and Cc are read from plain, grouped, quoted, broken, encoded and Exchange headers, but not from a recipient's name, the first 50 and each once, and a 15 MB list stays fast; `RECIPIENT_NOT_SHOWN` fires only when there is none (#71) |
| `TestInternalMail` | `SENDER_DOMAIN_UNRELATED` is Low when every recipient is a colleague of the sender, also on a subdomain, only with a trusted DMARC pass, and not for mail addressed to the sender itself (#71) |
| `TestFreeMailboxOrganization`, `TestFreeMailboxEverydayBrand` | a bank, brand, payment word or long number in the name of a free mailbox fires, also in lookalike letters; a business or person whose name is in the address, a club, a church office, a bank's own domain and an internet provider's own bills don't (#71) |
| `TestEverydayBrandWords`, `TestHonestNeighborOfBrand` | "Ledger", "Ripple" and "McAfee" alone count only when the subject or body is about the brand, not for "General Ledger", an accounting app, a yoga studio or a person called McAfee (#64); finance.com and tipple.com are no lookalikes, and ripple-yoga.com names no brand |
| `TestPressureWording`, `TestMoneyOffer` | each wording rule fires on its combination in each language, across tags and past hidden or lookalike characters, and stays quiet on each half alone, far-apart phrases, a password reset, a sign-in code, an invoice, a small donation, a list of small sums and a company's sales figures (#62, #71) |
| `TestCryptoLure` | `CRYPTO_LURE` is High for a wallet phrase, or a crypto word near a request, also in the subject and past hidden or lookalike characters, from a platform, a free mailbox, a sender with no name or only a role, a name in lookalike letters, and a brand's name on someone else's domain or under a cheap suffix, also just "Ledger", crypto words posing as a person's name and a two-letter domain. It is Low with nothing to open. An exchange (also with no name), a newsletter, a brand's own or country site, a friend, a colleague, crypto news, Apple's AirDrop, a GitHub notification, a ticker inside a link and a boarding pass stay quiet (#87) |
| `TestMailWords`, `TestWordingOnHugeBody` | the text those rules read, including text in other alphabets, and that 1 MB bodies stay fast, also with characters that normalizing would expand 18 times |
| `TestLinkTextClickTracker` | `LINK_TEXT_MISMATCH` is Low through a known tracker or gateway, and High with any one condition missing: a trusted DMARC pass, a listed tracker, no brand in the text (#74) |
| `TestHonestSmallSenders` | a club's Bcc newsletter and a plumber's invoice, both from Gmail, stay `CLEAN` (#71) |
| `TestReturnPathMismatch`, `TestParseReturnPath` | `RETURN_PATH_MISMATCH` fires (LOW, both domains as evidence) when From and Return-Path have different registered domains, and not for the same registered domain in any case, a missing or null `<>` Return-Path, an unknown domain on either side, or no From. An internationalized domain written in Unicode on one side and punycode on the other is one domain. Parsing uses the topmost Return-Path and records a ParseError for one that doesn't parse (#18) |
| `TestSenderDefaultTenantDomain` | `SENDER_DEFAULT_TENANT_DOMAIN` fires for a From on `onmicrosoft.com` or any subdomain, in any case, with the address as evidence, and scores 20 (SUSPICIOUS); not for a Reply-To there, `evil-onmicrosoft.com`, `onmicrosoft.com.evil.net`, `onmicrosoft.de` or an unparsed From (#17) |
| `TestDisplayNameObfuscated` | hidden and control characters inside a word (also next to digits and styled letters) and lookalike letters fire once; emoji, accents, a mislabeled Windows-1252 apostrophe, ™ or an emoji after a Cyrillic word and names in Cyrillic, Greek, Armenian, Japanese, Persian or Hindi don't |
| `TestBrandInMalformedName`, `TestNameReadingsStayApart` | a word that can't be decoded doesn't hide a brand in the words around it, and the readings of a name are never joined into one phrase |
| `TestAddressInMalformedName` | the embedded-address rule reads encoded names in quotes, and the sender's own address stays quiet, also with the next word glued on |
| `TestDisguiseChecksOnHugeName` | the disguise checks stay fast on 2 MB names, including characters that NFKC expands |
| `TestPaddingDoesNotHideName`, `TestCutDropsHalfWord` | blanks and hidden characters can't push a disguise past the 64 KB those checks read, the plain checks read the whole name, and the cut never leaves half a word or domain |
| `TestOddCharacterEndsWord` | a control or unassigned character ends a word or domain in link text and in a display name, as a space does |
| `TestObfuscatedEvidenceStartsWithAddress` | a long disguise can't push the sender's address out of the clipped evidence |
| `TestAddedBrands` | each brand added for #42 (Correios, Bradesco, Ledger, Trust Wallet, MetaMask, Mercado Pago) and #51 (Detran, Receita Federal), and several of #71's, fires on an impersonation and stays quiet on its own domains, including `banco.bradesco`, Mercado Pago's other country sites, any state's `detran.<state>.gov.br`, Receita Federal from fazenda.gov.br (its staff write from receita.fazenda.gov.br) and Portugal's "CTT Correios" from ctt.pt; bare "Ledger" and "General Ledger Team" don't fire, and Detran from another gov.br domain does, as does Receita Federal from a state treasury's `fazenda.sp.gov.br` |
| `TestDomainMatch` | a `*` in a brand domain is exactly one label: `detran.*.gov.br` matches `detran.sp.gov.br` but not `detran.gov.br` or `detran.a.b.gov.br` (#51) |
| `TestNameGapsAndJoins` | through `email.Parse`, the name rules on the cases in #44: fillers, superscript TM, U+02BC, a brand against Chinese or Japanese, the small palochka, unassigned characters in a quoted encoded name, and Cyrillic names touching Ⓡ, Ⓜ or ℡. `Dick\u0092s`, `O\u02bcBrien`, "Linked In", `jane@x.com™` from x.com, and UTF-8 names labeled ISO-8859-1 (`Ãcaro`, Cyrillic) stay quiet. An address split across two encoded-words still fires, and so does a domain with a filler inside it (`billing@acme\u3164corp.com`, `service@pay\u3164pal.com`, `alerts@secure.co\u3164m`), which a client may draw as nothing, and the sender's own address joined to the next encoded-word into another domain (`jane@x.com` then `Acme.Inc`, `alerts@secure.co` then `rp-bank.com`, `jane@x.co` then `Mpany`, or `.paypal.com`). Circled letters read as letters (`ⓅауⓅаⓁ`, `ⒶⓂⒶⓏⓄⓃ`, `Ⓡeceita Federal`, `MeⓇcado Pago`), except Ⓡ or Ⓜ ending a word or between a Latin word and one of another alphabet (`PayPalⓇ`, `PayPalⓂ`, `жⓇPayPal`), which ends the brand, as ℡ does (`DHL℡`). Unpadded base64 names a brand (`Secure PayPal`), and `Cryp\u3164to com` doesn't name crypto.com |
| `TestBrandInDisguisedName` | the brand rule sees through lookalike letters, a capital I used as an l, control characters, and fillers with or without a gap; crypto.com fires off its own domain, but not for `My-Crypto.com` or `Crypto com Maria`, and the word "crypto" doesn't |
| `TestDisguisedNameIsSuspicious` | the From name of `sample-12766` through `email.Parse`: exactly two sender findings, scoring 20 (SUSPICIOUS), with the hidden characters spelled out |
| `TestAttachmentRules`, `TestRiskyTypeSeverities` | exact severity and evidence for the three attachment rules, the `..\..\x.exe` path, and every extension in the §4.3 table |
| `TestSummary`, `TestSummaryOfForwardedEmail`, `TestSummaryOfHugeFields` | the report's summary: From, Subject and Date decoded, and the login results of the topmost trusted header, or the topmost one with none trusted, also from a header that names no server. A failure in a lower trusted header shows and a pass there doesn't; a pass for another domain, or in an attached email, isn't marked as proof. Huge, invalid fields stay under 3 KB (#76) |
| `TestVerdictText`, `TestNotChecked` (`cmd/phishcheck`) | the four verdict wordings and the score each starts at, with a failed analysis never read as nothing found; the `unchecked` line names login checks one by one when they ended in an error or in a pass that proves nothing, and all three with no trusted or usable result; also failed DNS lookups, attached emails and parse problems, once each. It is left out when all was checked (#78) |
| `TestOtherEmailsFailedChecksAreReported` | with an attached email, a failed DNS lookup or parse problem in the email the score isn't from is still reported (#78) |
| `TestPrintReportExplains`, `TestPrintEmailCleansEveryField`, `TestPrintEmailCases`, `TestPrintReportWriteError` (`cmd/phishcheck`) | the whole text report, with explanations, grouped repeats, every finding, and attachments cut at 10; a name that imitates an address stays in quotes, and a pass in an attached email is marked as no proof; control characters and long text in every field from the email can't forge a line or push the address or the trust note out; a report from before v0.4.0 prints without the summary; a failed write is an error (#76) |
| `TestPrintEmailSuggestsServer`, `TestPrintEmailServerAlreadySet` (`cmd/phishcheck`) | the report suggests the untrusted server's name for `PHISHCHECK_TRUSTED_AUTHSERV`, but not when a server is trusted, the header names none, the email is an attached one, or the name holds anything but letters, digits, `.`, `_` and `-`; with a server already set it shows the setting, cleaned, and never the name to switch to (#77) |
| `TestSampleEvidence` | exact rule IDs, severity and evidence for the seven §4.5 samples |
| `TestLevenshtein` | edit distance, counted in runes |
| `TestRuleEdgeCases` | header rules (DMARC, Reply-To, display name) on hand-built Messages; an international domain and its `xn--` form are one domain in Reply-To and the display name (#73); a DMARC fail beside a pass in one trusted header still fires |
| `TestReplyToMismatchAfterLongList` | an address on another domain after 5,000 on the sender's domain still gives `REPLY_TO_MISMATCH` |
| `TestReplyToPaddingKeepsScore` | a Reply-To list padded with repeats, subdomains of the sender's domain, no-TLD domains, IP literals, a bare public suffix, other domains, or long addresses that quote the same scores the same, with the same DNS findings, as the whole list; fails if `ruleCapFactor` or `maxDNSDomains` changes without its copy in `internal/email` |
| `TestHugeNameEvidenceIsSmall`, `TestHugePartEvidenceIsSmall`, `TestOrdinaryEvidenceUnchanged` | a 17 MB From name with many brands, and a 1 MB address, domain with no TLD, name or href, give under 100 KB of evidence in all rules, and the brand findings keep the address and brand (#46); a 191-byte name, a 246-byte address and a 1 KB URL are not cut |
| `TestSenderDomainDNS`, `TestDNSFailureNeverRaisesVerdict`, `TestDNSTimeoutIsEnforcedPerLookup`, `TestDNSContextExpired` | each DNS answer and the findings it gives; a timeout, SERVFAIL or expired context gives only INFO `DNS_LOOKUP_FAILED` and scores 0 (CLEAN); a blackholed resolver is cut off by the per-lookup timeout |
| `TestDNSSubdomainOfMailDomain`, `TestDNSSubdomainWithoutDMARCPass` | a From subdomain with no MX and a trusted DMARC pass loses `NO_MX` and `NXDOMAIN` when its registered domain has an MX, and keeps them when it doesn't or that lookup fails (INFO note naming the registered domain); `NO_SPF` is unaffected; no extra lookup when the subdomain has its own MX or the sender is the registered domain. Without a trusted pass for the From domain (no header, an untrusted pass, a trusted fail or none, a pass beside a trusted fail, a pass below a trusted header without one, a pass for another From domain or with no `header.from`), or for a Reply-To subdomain, the findings are as before and the registered domain is never asked (#49) |
| `TestDNSInvalidNamesAreNotLookedUp`, `TestDNSQueriesIDNsAsPunycode`, `TestDNSWhichDomainsAreQueried`, `TestMaxDNSLookupsIsTheWorstCase` | names the resolver would reject are never sent (INFO, not NXDOMAIN); IDNs are queried as `xn--`; only From and Reply-To domains, at most 3 distinct, with an INFO note when one is dropped; `MaxDNSLookups` matches the real worst case, three lookups for each of three domains plus one for the From subdomain's registered domain |
| `TestScore`, `TestDay3SampleScore` | the scoring table: INFO scores 0, the per-rule cap, mixed severities in one rule, a rule's weight override only for its High findings (a Low `LINK_TEXT_MISMATCH` is 5), findings about one problem counted once in any order, 20 is SUSPICIOUS and 50 is LIKELY_PHISHING |
| `TestUnwrap`, `TestUnwrapOneLevel` | Safe Links, ClickTime and Proofpoint (v1, v2, v3) unwrapping, lookalike gateway hosts, missing or repeated parameters, non-http targets, and one level only. Proofpoint links that are cut short, have too few or too many replaced characters, or whose target Proofpoint's decoder and a browser could read as different sites don't unwrap, nor do ones with a decoy target or parameter. Neither do ones with an escaped `*`, a marker only in the fragment, or a `%` or `+` in a v2 link. Links a browser repairs (line breaks, backslashes, `.` and `..` segments) are read as the browser sends them, and a target that isn't UTF-8 is made valid |
| `TestResolver` (`internal/dnstest`) | the fake resolver's answers and errors |
| `TestGoldenReports` | the full report for every `samples/synthetic/*.eml` against `internal/analyze/testdata/golden/`; `-update` rewrites them |
| `TestRulesOnSamples` | the exact list of rule IDs for each sample and inline case, so an extra finding fails too; every sample needs a row. Checks that evidence is non-empty and severity is set, not their values |

`cmd/worker` also tests `checkDNSTimeout`: the worker refuses a `PHISHCHECK_DNS_TIMEOUT` so long that `MaxDNSLookups` lookups would pass the 50 s job timeout.

### The no-network guard (§4.4)

The CI step "Worker makes no HTTP requests" greps `internal/` and
`cmd/worker/` for imports starting `"net/http`. It bans **direct** imports
only. `net/http` is still compiled into the worker through its dependencies
(gRPC, `publicsuffix`'s `cookiejar` type, and enmime's HTML-to-text chain), so
a dependency-graph check can't replace it. The grep also says nothing about
`net.Dial`, DNS lookups or `os/exec`; the review checks those (CHECKLIST item 6).
It is a CI step only: `make test` does not run it.

### Gaps

Open defects are in [the Day 4 review](review/2026-12-04-day4.md); no test pins
their current behavior. Not tested yet:

- **Branches never run:** an unparseable URL in `URLs()`, a non-default port
  in URL dedupe, an attachment name with no extension, a bare
  `0x` IPv4 part, text or iframe links competing for room under the link cap.
- **Not asserted in the nesting fallback:** `<style>` skipping, and an anchor
  closed by the next `<a>`.
- **DNS in `make e2e`:** the e2e worker uses the real resolver, so its "no finding above INFO" check depends on live DNS for `example.org`.
- **Not tested:** a resolver that answers NXDOMAIN for every name still scores
  NXDOMAIN, and the integration test covers one happy-path sample only.
