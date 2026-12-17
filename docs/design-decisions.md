# Design decisions

## 1. Why is the upload client-streaming?
gRPC's default receive limit is 4 MB per message, and emails with attachments can be bigger. The CLI sends 64 KB chunks. Streaming removes that ceiling, so the server sets its own: it rejects an upload as soon as it passes 25 MB, and gives up on one that takes over two minutes. The cost is that the API still buffers each email in memory, so many large uploads at once add up.

## 2. Why does the stream carry a job ID instead of the email?
This is the claim-check pattern. The email is stored under its own key with a 7-day TTL, and the stream carries only the job ID, so queue entries stay small. The API writes the email, then the job state, then the stream entry, so a worker never sees an ID before its data exists. The cost is that these can disagree: if the final write fails, the job stays QUEUED and no worker picks it up.

## 3. What happens when a worker dies mid-job?
The entry stays in the consumer group's pending list because it was never acknowledged. Every 30 seconds, workers use XAUTOCLAIM to take entries idle for over 60 seconds, so recovery takes up to about 90 seconds. Each start is counted, and after three the job goes to a dead-letter stream. Crashes and panics are retried; ordinary errors and timeouts are marked FAILED. Delivery is at least once, so a job can run twice.

## 4. Why not trust every Authentication-Results header?
A sender can add a header claiming that SPF, DKIM and DMARC passed. I only believe one whose authserv-id matches the configured receiving server. With nothing configured, nothing is trusted. Other headers are shown as information and add no points. The limit: this is only safe if that server strips incoming headers that claim its own ID. Otherwise an attacker can forge a trusted one.

## 5. Why never fetch URLs or resolve link hostnames?
Links can carry per-recipient tokens, even in the hostname, so a request or DNS lookup can tell the attacker the message was opened. Fetching could also download malicious content. I do look up the From and Reply-To domains, which an attacker may control, so some signal can still leak. A CI check blocks direct `net/http` imports in worker code. It catches mistakes, but it is not a network sandbox.

## 6. Why distroless, non-root images?
The worker parses hostile input. The images have no shell or package manager and run as an unprivileged user, which leaves an attacker fewer tools and permissions. It does not prevent exploitation. Code running inside the worker could still reach the network and Redis, which has no password and holds the stored emails. Redis authentication and network restrictions would be the next hardening steps.

## 7. Where are the false positives?
On 113 legitimate emails from my own inbox, 4 (3.5%) were flagged. Click-tracking links were the main cause before the last fix: they trigger LINK_TEXT_MISMATCH, which alone is enough for SUSPICIOUS. A link to the sender's own DMARC-verified domain now gives only a Low finding (5 points), unless its text names a listed brand. Safe Links and ClickTime are unwrapped, but Proofpoint and Amazon SES are not. A legitimate sender subdomain with no DNS records and no DMARC result also reaches SUSPICIOUS. A different Reply-To adds points but not enough alone. The sample is one person's inbox, so the rate is rough.

## 8. What would I build next, and in what order?
First, I'd work through the open GitHub issues, because new features don't help if the verdicts can't be trusted. Several are known ways phishing gets past the rules, such as disguised display names, wrapped links and unusual IP addresses. A SOC analyst might close a real attack that scored CLEAN. I'd start by collecting legitimate mail (issue #19), so I can check that each fix doesn't add false positives. Then I'd fix detection gaps and the risk of losing pending jobs. After that: Postgres history, TLS and authentication, then reputation enrichment. If others needed access sooner, TLS and authentication would come first.