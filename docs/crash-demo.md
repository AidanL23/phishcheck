# Crash recovery demo

A worker is killed with SIGKILL while holding a job. The other worker
reclaims the job and finishes it.

## Reproduce

1. Set `PHISHCHECK_DEBUG_SLEEP: "30s"` on the worker service in
   `deploy/docker-compose.yml`, then start the stack with a 30 s stall in every job:
   `docker compose -f deploy/docker-compose.yml up --build -d --wait`
2. Submit a sample and follow it:
   `go run ./cmd/phishcheck submit samples/synthetic/lookalike.eml --wait`
3. Within 30 s, in a second terminal, find the worker that logged
   `debug sleep: job is RUNNING`:
   `docker compose -f deploy/docker-compose.yml logs worker`
4. Its `worker_id` starts with the container ID. Kill that container:
   `docker kill <container ID>`
5. Afterwards, set the value back to `"0s"` and run
   `docker compose -f deploy/docker-compose.yml up -d --wait`
   to turn the stall off and bring the killed worker back.

## CLI output

```text
QUEUED   0.0s
RUNNING  +4.5ms    (c405b8fb6558-c753)
RUNNING  +63.8s    (b2f378eab17c-1ed6, attempt 2)
DONE     +93.9s
```

## Worker logs (UTC)

The last column is the attempt number.

```text
19:15:29  c405b8fb6558-c753  debug sleep: job is RUNNING, kill this worker now to test reclaim
19:16:33  b2f378eab17c-1ed6  reclaimed job, retrying
19:16:33  b2f378eab17c-1ed6  debug sleep: job is RUNNING, kill this worker now to test reclaim
19:17:03  b2f378eab17c-1ed6  job done  2
```

## What this shows

- The job survives because it stays pending until a worker acks it.
- Recovery takes up to about 90 s, plus the rerun.
- Delivery is at-least-once: the second worker runs the whole job again.
- The killed container stayed exited (code 137). `restart: unless-stopped`
  did not restart it after `docker kill`; the other replica did the work.