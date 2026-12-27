# Design decisions

## 1. Why is the upload client-streaming?
gRPC's default receive limit is 4 MB per message, and emails with attachments can be bigger. The CLI sends 64 KB chunks. Streaming removes that ceiling, so the server sets its own: it rejects an upload as soon as it passes 25 MB, and gives up on one that takes over two minutes. The cost is that the API still buffers each email in memory, so many large uploads at once add up.

## 2. Why does the stream carry a job ID instead of the email?
This is the claim-check pattern. The email is stored under its own key with a 7-day TTL, and the stream carries only the job ID, so queue entries stay small. The API writes the email, then the job state, then the stream entry, so a worker never sees an ID before its data exists. The cost is that these can disagree: if the final write fails, the job stays QUEUED and no worker picks it up.

The queue also has a limit. Finished jobs are deleted from the stream, so its length is the number of jobs waiting or running, and at 10,000 the API refuses new emails before storing anything. I'd rather tell the client to retry than accept a job and lose it when Redis trims the stream.

## 3. What happens when a worker dies mid-job?
The entry stays in the consumer group's pending list because it was never acknowledged. Every 30 seconds, workers use XAUTOCLAIM to take entries idle for over 60 seconds, so recovery takes up to about 90 seconds. Each start is counted, and after three the job goes to a dead-letter stream. Crashes and panics are retried; ordinary errors and timeouts are marked FAILED. Delivery is at least once, so a job can run twice.

## 4. Why not trust every Authentication-Results header?
A sender can add a header claiming that SPF, DKIM and DMARC passed. I only believe one whose authserv-id matches the configured receiving server. With nothing configured, nothing is trusted. Other headers are shown as information and add no points. The limit: this is only safe if that server strips incoming headers that claim its own ID. Otherwise an attacker can forge a trusted one.

A trusted DMARC pass removes or lowers some findings, so it has a stricter rule than a failure: it counts only from the topmost trusted header. The receiving server adds its header above the ones the message came with, so a lower one may be the sender's. A failure counts from any trusted header, because forging one only hurts the sender. The cost is that a server that writes its DMARC result in a lower header gets no benefit from a pass.

## 5. Why never fetch URLs or resolve link hostnames?
Links can carry per-recipient tokens, even in the hostname, so a request or DNS lookup can tell the attacker the message was opened. Fetching could also download malicious content. I do look up the From and Reply-To domains, which an attacker may control, so some signal can still leak. A CI check blocks direct `net/http` imports in worker code. It catches mistakes, but it is not a network sandbox.

## 6. Why distroless, non-root images?
The worker parses hostile input. The images have no shell or package manager and run as an unprivileged user, which leaves an attacker fewer tools and permissions. It does not prevent exploitation. Code running inside the worker could still reach the network and Redis, which has no password and holds the stored emails. Redis authentication and network restrictions would be the next hardening steps.

## 7. Where are the false positives?
On 113 legitimate emails from my own inbox, 4 (3.5%) were flagged, down from 33 before v0.2.0. That is with my mail server trusted. With none configured, 29 are flagged, because the two biggest fixes need a trusted DMARC pass:
- **Click-tracking links.** They trigger LINK_TEXT_MISMATCH, which alone is enough for SUSPICIOUS. A link to the sender's own domain now gives only a Low finding (5 points), unless its text names a listed brand.
- **Sender subdomains with no DNS records.** Those findings are dropped when the main domain receives mail.

Both fixes trust whoever owns the sending domain, and an attacker can own one too. Such an attacker can show a brand outside my list and get 5 points instead of 25.

**Senders nothing backs up.** `AUTH_SENDER_UNVERIFIED` is worth 15 points, not enough alone. None of my 166 legitimate emails trips it, but almost none of them is work mail, so I also had 110 honest emails written by AI that didn't know the rules. **Those are simulated, not real mail**, and never count toward the rates above. They showed that a small firm with no SPF record was scored for it twice. Counting one problem once took the simulated false alarms from 7 to 1, and still flags 451 more of the 8,994 phishing emails I tune on.

**Senders the mail never mentions.** `SENDER_DOMAIN_UNRELATED` is worth 20, enough alone, because honest mail nearly always names its sender somewhere. In the emails I tune on it fires on 5,793 of 8,994 phishing emails and none of 166 legitimate ones. A plain note gets only 5: every simulated honest email it fired on was one of those, except a small shop whose domain doesn't fit its name and whose mail service rewrites every link. Mail whose links all go to the site of the sender's name also gets 5. One such link isn't enough, because phishing copies a brand's whole footer.

**Small signals.** The rest of the missed phishing has no single cause, so I added several signals and compared each with the version before it:
- **A sender with no usable address** was by far the biggest: about 9% of the phishing set. It is worth 20 points only with a link that leaves the reader's company, because copiers and servers send from names like `scan@mfp-2floor` too.
- **No recipient, a bank's name on Gmail, more brands and big sums of money** are worth 10 each, so none is enough alone. A listed brand on a free mailbox is two of them, and reaches 20 on purpose: Nubank or Ledger doesn't write from Gmail.
- **Pressure wording** is worth 5. I checked the phrases on about 10,800 honest emails from two old public collections (Enron and SpamAssassin, around 2001). It fires on 5 of them. The word "million" was in 3% of that mail, so a sum counts only next to a word such as "inheritance".

**Crypto lures.** About 18 of the 45 hand-labelled phishing emails still missed after that were about crypto. `CRYPTO_LURE` needs two things: the text wants something done with the reader's crypto, and the sender's name fits neither its domain nor its address. It is worth 20, enough alone, or 5 when there is nothing to open. On the emails I tune on it adds 89 phishing emails and no legitimate one, but that set has almost no honest crypto mail. My first version fired on single words and caught 28 more, but it would also have flagged "BTC fell 3%", and most of its hits were "btc" or "xrp" inside random link codes. It has no off switch: a setting would only help someone who had already been hit by a false alarm, and the same email should get the same verdict everywhere.

Simulated mail (written by AI, not real) showed that a small club often has both a weak SPF setup and a Bcc list, so those count once.

What still gets flagged: links through Amazon SES when the sender has no DMARC pass, and subdomains with no DNS records when there is no DMARC result. The sample is small and one person's inbox, so the rate is rough.

## 8. What would I build next, and in what order?
First I worked through the GitHub issues, because new features don't help if the verdicts can't be trusted. I fixed detection gaps such as unusual IP addresses, wrapped links and disguised names, then the queue losing jobs. Last, I collected legitimate mail, measured the false positives and fixed the main causes.

The Docker setup can now be given a trusted server too, so it can reach the lower false-positive rate. It still trusts none by default, because only the user knows which server received their mail.

What's left there: grow the legitimate sample beyond one inbox (issue #19). The largest remaining gap is that 39% of the phishing set still scored CLEAN in v0.2.0. The rules added since will be measured on held-back emails before v0.3.0.

After that, in order: a command that analyzes an email without the server, Postgres history, TLS and authentication, and a web UI. Kubernetes is optional, because one machine is enough for the mail this handles. A full security audit comes last, before 1.0.0. If others needed access sooner, TLS and authentication would come first.
