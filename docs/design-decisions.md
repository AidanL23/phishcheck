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

The text report's `auth` line shows these results with a note on whether they were believed. It follows the rules: a failure in a lower trusted header shows, a pass there doesn't.

A missing or mistyped server name used to trust nothing without a word. Now the worker warns when none is set, a value that can't be a name stops it at startup, and the report suggests the name in the topmost header. It is only a suggestion, because the sender may have written that header. For the same reason, once a server is set the report never suggests another: switching to a name the sender chose would make a forged pass count. It shows the setting instead, so a typo stands out. For an attached email there is none, because its header names the server of whoever forwarded it.

A trusted DMARC pass removes or lowers some findings, so it has a stricter rule than a failure: it counts only from the topmost trusted header. The receiving server adds its header above the ones the message came with, so a lower one may be the sender's. A failure counts from any trusted header, because forging one only hurts the sender. The cost is that a server that writes its DMARC result in a lower header gets no benefit from a pass.

## 5. Why never fetch URLs or resolve link hostnames?
Links can carry per-recipient tokens, even in the hostname, so a request or DNS lookup can tell the attacker the message was opened. Fetching could also download malicious content. I do look up the From and Reply-To domains, which an attacker may control, so some signal can still leak. A CI check blocks direct `net/http` imports in worker code. It catches mistakes, but it is not a network sandbox.

## 6. Why distroless, non-root images?
The worker parses hostile input. The images have no shell or package manager and run as an unprivileged user, which leaves an attacker fewer tools and permissions. It does not prevent exploitation. Code running inside the worker could still reach the network and Redis, which has no password and holds the stored emails. Redis authentication and network restrictions would be the next hardening steps.

## 7. Where are the false positives?
On 81 legitimate emails held back while I built the new rules, v0.3.0 flags 19 (23%), and v0.2.2 flags 18. That is with my mail server trusted. With none configured, 26 are flagged.

Until then I believed the rate was 3.5%, from 113 emails. I had fixed the rules on those same emails, so of course they did well. A set held back until the new rules were final, most of it from a second inbox, showed the real picture. I run that kind of check once per set: after looking at the results, those emails can't test anything again.

**What gets flagged.** All 19 pass SPF, DKIM and DMARC. They come from 11 senders, mostly small businesses and newsletters that send through a service such as Constant Contact. Older rules cause most of it, because such mail has several of these at once:
- a Reply-To on the business's own domain, not the service's
- a sending subdomain with no SPF or MX record, or none at all
- link text that shows one site while the link goes through a click tracker

**Fixed before, with a trusted DMARC pass:**
- **Click-tracking links.** A link to the sender's own domain, or through a known tracker, gives only a Low finding (5 points), unless its text names a listed brand.
- **Sender subdomains with no DNS records.** Those findings are dropped when the main domain receives mail. Some services' main domains don't, so their mail is still flagged.

Both fixes trust whoever owns the sending domain, and an attacker can own one too. Such an attacker can show a brand outside my list and get 5 points instead of 25.

**Why I kept a rule that missed the bar.** Before the final check I wrote down that v0.3.0 should catch more phishing than v0.2.2 with no more false positives, and that a new rule that flags honest mail would be left out. It caught 88.2% of the phishing set, up from 65.9%, but flagged one more honest email. `SENDER_DOMAIN_UNRELATED` was the only new rule that tipped honest mail over: 3 emails from 2 senders. I kept it anyway, knowing I decided that after seeing the result:
- Without it, about 9.5 points less of the phishing set would be flagged.
- Three emails from two senders are too few to tell how often it is wrong.

I'll decide again when I have enough new honest mail to test it properly.

**Senders nothing backs up.** `AUTH_SENDER_UNVERIFIED` is worth 15 points, not enough alone. None of my 166 legitimate emails trips it, but almost none of them is work mail, so I also had 110 honest emails written by AI that didn't know the rules. **Those are simulated, not real mail**, and never count toward the rates above. They showed that a small firm with no SPF record was scored for it twice. Counting one problem once took the simulated false alarms from 7 to 1, and still flags 451 more of the 8,994 phishing emails I tune on.

**Senders the mail never mentions.** `SENDER_DOMAIN_UNRELATED` is worth 20, enough alone, because honest mail nearly always names its sender somewhere. In the emails I tune on it fires on 5,793 of 8,994 phishing emails and none of 166 legitimate ones. On the held-back ones it was the finding that tipped 3 of 81 legitimate emails over. A plain note gets only 5: every simulated honest email it fired on was one of those, except a small shop whose domain doesn't fit its name and whose mail service rewrites every link. Mail whose links all go to the site of the sender's name also gets 5. One such link isn't enough, because phishing copies a brand's whole footer.

**Small signals.** The rest of the missed phishing has no single cause, so I added several signals and compared each with the version before it:
- **A sender with no usable address** was by far the biggest: about 9% of the phishing set. It is worth 20 points only with a link that leaves the reader's company, because copiers and servers send from names like `scan@mfp-2floor` too.
- **No recipient, a bank's name on Gmail, more brands and big sums of money** are worth 10 each, so none is enough alone. A listed brand on a free mailbox is two of them, and reaches 20 on purpose: Nubank or Ledger doesn't write from Gmail.
- **Pressure wording** is worth 5. I checked the phrases on about 10,800 honest emails from two old public collections (Enron and SpamAssassin, around 2001). It fires on 5 of them. The word "million" was in 3% of that mail, so a sum counts only next to a word such as "inheritance".

**Crypto lures.** Of 300 emails that two AI agents labelled separately, both called 184 phishing. 45 of those were still missed after that, and about 18 were about crypto. `CRYPTO_LURE` needs two things: the text wants something done with the reader's crypto, and the sender's name fits neither its domain nor its address. It is worth 20, enough alone, or 5 when there is nothing to open. On the emails I tune on it adds 92 phishing emails and no legitimate one, but that set has almost no honest crypto mail. My first version fired on single words and caught 25 more, but it would also have flagged "BTC fell 3%", and most of its hits were "btc" or "xrp" inside random link codes. It has no off switch: a setting would only help someone who had already been hit by a false alarm, and the same email should get the same verdict everywhere.

Simulated mail (written by AI, not real) showed that a small club often has both a weak SPF setup and a Bcc list, so those count once.

On the last 61 simulated honest emails, sealed until the rules were final, 3 are flagged, against none in v0.2.2. All 3 have `AUTH_SENDER_UNVERIFIED` and a Reply-To on another domain.

## 8. What happens to an email attached to another one?
Staff often report phishing by forwarding it as an attachment. Up to v0.3.0 only the outer email was read, so such a sample scored 0, `CLEAN`. Now both are analyzed, and the verdict is that of the one with the higher score. On a tie that is the attached one.

- **Why not always the attached one?** Then attaching any harmless email to a phishing one would hide it.
- **Why does the report list the other one's findings too?** A phisher could attach a decoy that scores higher, and the real link would be missing from the report. They are marked and worth 0 points. Each email is sure of half the 1000 links a report can hold, so padding one can't push out the other's.
- **Why not add the scores?** Two harmless emails with a weak finding each would become suspicious together.
- **In its login results, a failure counts, but a DMARC pass excuses nothing.** They sit in the body of the outer email, so whoever sent that could have written them, even in my own server's name. A forged DMARC pass would lower the score, while a forged failure can't. An SPF or DKIM pass still keeps `AUTH_SENDER_UNVERIFIED` quiet, as leaving the header out would. The cost: an honest forwarded email loses what a DMARC pass excuses, and someone could edit a copy to make an honest email look bad.
- **Only a single one, one level deep.** That keeps the work at most double. The DNS timeout is halved, so the lookups still fit the job's 50 s. Anything skipped gets an Info note.
- **It is parsed as text, never opened or run**, like the outer email, with the same limit of 500 parts.

I could test this only on made-up emails: none of the 9,160 real ones I tune on holds an attached email. Their results are all unchanged.

A file that isn't an email, such as a saved web page or an Outlook `.msg`, now fails with a clear message. The parser reads almost anything as an email with no headers, and 0, `CLEAN` is the wrong answer for a file nobody analyzed.

## 9. Why does the report never say "clean"?
"Clean" sounds like a promise that the email is safe. It only ever meant that the rules added up to less than 20 points, and 5% of the phishing emails I tune on score 0. So the text report says "Nothing found" for 0 and "Low score" for 1 to 19, and a line under the verdict names what couldn't be checked.

"Likely phishing" claimed too much the other way. The rules find forged senders and misleading links, and ordinary spam has those too. "High risk" says what the score supports: don't trust this sender. There is no separate spam verdict, because the two look alike to the rules, and phishing wrongly marked as spam would be ignored.

The score has no upper limit: more warning signs always mean a higher score, and the strongest cases come out around 100. I didn't cap or stretch it to 100, because it would then look like a percentage, and it isn't a probability.

`--json` and the API keep the old names, such as `VERDICT_CLEAN`, so scripts don't break.

## 10. What would I build next, and in what order?
First I worked through the GitHub issues, because new features don't help if the verdicts can't be trusted. I fixed detection gaps such as unusual IP addresses, wrapped links and disguised names, then the queue losing jobs. Last, I collected legitimate mail, measured the false positives and fixed the main causes I could see.

The Docker setup can now be given a trusted server too, so it flags less honest mail. It still trusts none by default, because only the user knows which server received their mail.

What's left there, and first: the false positives on mail sent through services, which the held-back emails showed. Any fix needs new honest mail to prove it, from more people than me (issue #19).

After that, in order: a command that analyzes an email without the server, Postgres history, optional lookups of domain age and file reputation (off by default), TLS and authentication, and a web UI. Kubernetes is optional, because one machine is enough for the mail this handles. A full security audit comes last, before 1.0.0. If others needed access sooner, TLS and authentication would come first.
