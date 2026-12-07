package main

import (
	"context"
	"fmt"
	"net"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
)

// healthTimeout bounds the whole probe. It is kept below the 3 s healthcheck
// timeout in deploy/docker-compose.yml, so the probe gives up and logs its own
// error before Docker kills it.
const healthTimeout = 2 * time.Second

// probeAddr turns the server's listen address into one a client can dial.
// A listen address like ":50051" or "[::]:50051" means "all interfaces", which
// is not a valid dial target, so it becomes the loopback address.
func probeAddr(listen string) (string, error) {
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return "", fmt.Errorf("parse listen address %q: %w", listen, err)
	}
	switch host {
	case "", "0.0.0.0", "::":
		host = "127.0.0.1"
	}
	return net.JoinHostPort(host, port), nil
}

// runHealthcheck asks the local server's grpc.health.v1 service for its status.
// It returns nil only when the server answers SERVING.
func runHealthcheck(listenAddr string, timeout time.Duration) error {
	addr, err := probeAddr(listenAddr)
	if err != nil {
		return err
	}

	// Plaintext is correct here: the probe only ever talks to localhost, and the
	// API itself is plaintext (see Known limitations in the README).
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return fmt.Errorf("dial %s: %w", addr, err)
	}
	defer conn.Close()

	// No WaitForReady: if nothing is listening, Check fails immediately with
	// Unavailable instead of retrying until the timeout.
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	// An empty Service name asks about the server as a whole.
	resp, err := healthpb.NewHealthClient(conn).Check(ctx, &healthpb.HealthCheckRequest{})
	if err != nil {
		return fmt.Errorf("health check %s: %w", addr, err)
	}
	if resp.GetStatus() != healthpb.HealthCheckResponse_SERVING {
		return fmt.Errorf("%s reports %s", addr, resp.GetStatus())
	}
	return nil
}
