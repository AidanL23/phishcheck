//go:build integration

// Package integration runs the whole pipeline in one process against a real
// Redis: gRPC client -> API -> Redis stream -> worker -> report.
//
//	REDIS_ADDR=localhost:6379 go test -tags integration ./internal/integration/
package integration

import (
	"context"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	pb "github.com/AidanL23/phishcheck/gen/go/phishcheck/v1"
	"github.com/AidanL23/phishcheck/internal/analyze"
	"github.com/AidanL23/phishcheck/internal/api"
	"github.com/AidanL23/phishcheck/internal/dnstest"
	"github.com/AidanL23/phishcheck/internal/queue"
	"github.com/AidanL23/phishcheck/internal/store"
	"github.com/AidanL23/phishcheck/internal/worker"
)

// testDB is this package's own Redis database. The queue integration tests
// flush DB 15, and go test runs packages in parallel, so sharing it would
// let one package wipe the other's data mid-test.
const testDB = 14

func newRedis(t *testing.T) *redis.Client {
	t.Helper()
	addr := os.Getenv("REDIS_ADDR")
	if addr == "" {
		t.Skip("REDIS_ADDR not set")
	}
	rdb := redis.NewClient(&redis.Options{Addr: addr, DB: testDB})
	if err := rdb.FlushDB(context.Background()).Err(); err != nil {
		t.Fatalf("FLUSHDB on DB %d: %v", testDB, err)
	}
	t.Cleanup(func() {
		rdb.FlushDB(context.Background())
		rdb.Close()
	})
	return rdb
}

// startPipeline starts the API on a free local port and one worker, both on
// rdb, and returns a client for the API. Everything stops when the test ends.
func startPipeline(t *testing.T, rdb *redis.Client) pb.PhishCheckServiceClient {
	t.Helper()
	st, err := store.New(rdb, time.Hour)
	if err != nil {
		t.Fatalf("store.New: %v", err)
	}

	// API. Port 0 asks the OS for a free port, so tests never collide.
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := grpc.NewServer()
	pb.RegisterPhishCheckServiceServer(srv, api.New(st, queue.NewProducer(rdb), 25<<20, queue.MaxBacklog))
	go srv.Serve(lis)
	t.Cleanup(srv.Stop)

	// Worker. The loop in cmd/worker can't be imported, so this is its core:
	// read a job, handle it.
	q := queue.NewConsumer(rdb, "integration-worker")
	if err := q.EnsureGroup(context.Background()); err != nil { // before any submit
		t.Fatalf("EnsureGroup: %v", err)
	}
	deps := analyze.Deps{
		// Every domain in the sample has an MX and an SPF record, so the
		// verdict comes from the email and not from DNS.
		Resolver:   healthyDNS("payment-alerts.example.org"),
		DNSTimeout: time.Second,
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	w := worker.New(st, q, "integration-worker", logger, deps, worker.Debug{})

	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		for ctx.Err() == nil {
			job, err := q.Next(ctx)
			if err != nil {
				continue // idle, or ctx cancelled: the loop condition decides
			}
			w.Handle(context.WithoutCancel(ctx), job)
		}
	}()
	// Stop the worker and wait for it before the Redis client closes
	// (cleanups run last-in first, and this one was registered after
	// newRedis's).
	t.Cleanup(func() { stop(); <-done })

	conn, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("grpc.NewClient: %v", err)
	}
	t.Cleanup(func() { conn.Close() })
	return pb.NewPhishCheckServiceClient(conn)
}

// healthyDNS answers every listed domain with an MX and an SPF record.
func healthyDNS(domains ...string) *dnstest.Resolver {
	r := &dnstest.Resolver{MX: map[string][]*net.MX{}, TXT: map[string][]string{}}
	for _, d := range domains {
		r.MX[d] = []*net.MX{{Host: "mx." + d + ".", Pref: 10}}
		r.TXT[d] = []string{"v=spf1 -all"}
	}
	return r
}

// submit streams raw to the API the way the CLI does, and returns the job ID.
func submit(t *testing.T, c pb.PhishCheckServiceClient, name string, raw []byte) string {
	t.Helper()
	stream, err := c.SubmitEmail(context.Background())
	if err != nil {
		t.Fatalf("SubmitEmail: %v", err)
	}
	// Two chunks, so the server's reassembly runs. The filename goes on the
	// first message only.
	half := len(raw) / 2
	for _, req := range []*pb.SubmitEmailRequest{
		{Filename: name, Data: raw[:half]},
		{Data: raw[half:]},
	} {
		if err := stream.Send(req); err != nil {
			t.Fatalf("Send: %v", err)
		}
	}
	resp, err := stream.CloseAndRecv()
	if err != nil {
		t.Fatalf("CloseAndRecv: %v", err)
	}
	return resp.GetJobId()
}

func TestPipelineLookalike(t *testing.T) {
	rdb := newRedis(t)
	client := startPipeline(t, rdb)

	raw, err := os.ReadFile(filepath.Join("..", "..", "samples", "synthetic", "lookalike.eml"))
	if err != nil {
		t.Fatalf("read sample: %v", err)
	}
	jobID := submit(t, client, "lookalike.eml", raw)

	// Follow the job to the end. The deadline turns a stuck worker into a
	// failure in seconds, not a CI job that hangs until it times out.
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	watch, err := client.WatchReport(ctx, &pb.WatchReportRequest{JobId: jobID})
	if err != nil {
		t.Fatalf("WatchReport: %v", err)
	}
	var last *pb.JobStatus
	for {
		msg, err := watch.Recv()
		if err != nil { // includes io.EOF: the stream ended before a final state
			t.Fatalf("watch ended at %v: %v", last.GetState(), err)
		}
		last = msg.GetStatus()
		if last.GetState() == pb.JobState_JOB_STATE_DONE || last.GetState() == pb.JobState_JOB_STATE_FAILED {
			break
		}
	}
	if last.GetState() != pb.JobState_JOB_STATE_DONE {
		t.Fatalf("job ended %v: %s", last.GetState(), last.GetError())
	}

	got, err := client.GetReport(ctx, &pb.GetReportRequest{JobId: jobID})
	if err != nil {
		t.Fatalf("GetReport: %v", err)
	}
	r := got.GetReport()
	if r == nil {
		t.Fatal("state is DONE but the response has no report")
	}
	if r.GetJobId() != jobID || r.GetFilename() != "lookalike.eml" {
		t.Errorf("job_id %q, filename %q", r.GetJobId(), r.GetFilename())
	}
	if r.GetWorkerId() != "integration-worker" {
		t.Errorf("worker_id = %q", r.GetWorkerId())
	}
	if r.GetVerdict() != pb.Verdict_VERDICT_SUSPICIOUS || r.GetScore() != 25 {
		t.Errorf("verdict %v score %d, want SUSPICIOUS 25", r.GetVerdict(), r.GetScore())
	}
	if len(r.GetFindings()) == 0 || r.GetFindings()[0].GetRuleId() != "URL_LOOKALIKE_DOMAIN" {
		t.Errorf("findings = %v, want URL_LOOKALIKE_DOMAIN first", r.GetFindings())
	}

	// The worker acks after it sets DONE, so the entry may still be pending
	// for a moment. Poll briefly rather than sleeping a fixed time.
	deadline := time.Now().Add(3 * time.Second)
	for {
		p, err := rdb.XPending(context.Background(), queue.Stream, queue.Group).Result()
		if err != nil {
			t.Fatalf("XPENDING: %v", err)
		}
		if p.Count == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d entries still pending: the job was never acked", p.Count)
		}
		time.Sleep(50 * time.Millisecond)
	}
}
