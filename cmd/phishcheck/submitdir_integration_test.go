//go:build integration

package main

import (
	"context"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
	"google.golang.org/grpc"

	pb "github.com/AidanL23/phishcheck/gen/go/phishcheck/v1"
	"github.com/AidanL23/phishcheck/internal/analyze"
	"github.com/AidanL23/phishcheck/internal/api"
	"github.com/AidanL23/phishcheck/internal/dnstest"
	"github.com/AidanL23/phishcheck/internal/queue"
	"github.com/AidanL23/phishcheck/internal/store"
	"github.com/AidanL23/phishcheck/internal/worker"
)

// testDB is this file's own Redis database. internal/integration flushes 14
// and the queue tests 15, and go test runs packages in parallel.
const testDB = 13

// A batch larger than the backlog limit: the API refuses some uploads with
// "queue full", submit-dir waits and resends them, and every file still
// gets a report. Runs against a real Redis:
//
//	REDIS_ADDR=localhost:6379 go test -tags integration ./cmd/phishcheck/
func TestSubmitDirRetriesWhenQueueFull(t *testing.T) {
	addr := os.Getenv("REDIS_ADDR")
	if addr == "" {
		t.Skip("REDIS_ADDR not set")
	}
	ctx := context.Background()
	rdb := redis.NewClient(&redis.Options{Addr: addr, DB: testDB})
	if err := rdb.FlushDB(ctx).Err(); err != nil {
		t.Fatalf("FLUSHDB on DB %d: %v", testDB, err)
	}
	t.Cleanup(func() {
		rdb.FlushDB(context.Background())
		rdb.Close()
	})
	st, err := store.New(rdb, time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	// API with the backlog limit lowered from 10,000 to 2.
	const maxBacklog, files = 2, 8
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := grpc.NewServer()
	pb.RegisterPhishCheckServiceServer(srv, api.New(st, queue.NewProducer(rdb), 25<<20, maxBacklog))
	go srv.Serve(lis)
	t.Cleanup(srv.Stop)

	// One worker, slowed down so uploads outrun it and the queue fills.
	q := queue.NewConsumer(rdb, "submitdir-worker")
	if err := q.EnsureGroup(ctx); err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	deps := analyze.Deps{Resolver: &dnstest.Resolver{}, DNSTimeout: time.Second}
	w := worker.New(st, q, "submitdir-worker", logger, deps, worker.Debug{Sleep: 200 * time.Millisecond})
	wctx, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for wctx.Err() == nil {
			job, err := q.Next(wctx)
			if err != nil {
				continue
			}
			w.Handle(context.WithoutCancel(wctx), job)
		}
	}()
	t.Cleanup(func() { stop(); <-done })

	raw, err := os.ReadFile("../../samples/synthetic/clean.eml")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for i := range files {
		if err := os.WriteFile(filepath.Join(dir, string(rune('a'+i))+".eml"), raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	t.Setenv("PHISHCHECK_ADDR", lis.Addr().String())
	var runErr error
	stderr := captureStderr(t, func() {
		runErr = runSubmitDir(ctx, []string{dir, "--wait", "--timeout", "1m"})
	})
	// --wait returns nil only if every file got a report.
	if runErr != nil {
		t.Fatalf("submit-dir: %v\nstderr:\n%s", runErr, stderr)
	}
	if !strings.Contains(stderr, "queue full, waiting to retry") {
		t.Errorf("the queue never filled, so the retry wasn't tested; stderr:\n%s", stderr)
	}
	// Finished entries are deleted, so nothing is left on the stream.
	if n, err := rdb.XLen(ctx, queue.Stream).Result(); err != nil || n != 0 {
		t.Errorf("stream length = %d, %v; want 0", n, err)
	}
}
