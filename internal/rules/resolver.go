package rules

import (
	"context"
	"net"
)

// Resolver is the only network access rules get. It lists just the lookups the
// sender-domain rules need, so tests can swap in a fake and never touch DNS.
type Resolver interface {
	LookupMX(ctx context.Context, name string) ([]*net.MX, error)
	LookupTXT(ctx context.Context, name string) ([]string, error)
	LookupHost(ctx context.Context, host string) ([]string, error)
}

// Compile-time check: the build fails if *net.Resolver stops satisfying Resolver.
var _ Resolver = (*net.Resolver)(nil)

// NewResolver returns the resolver the binaries use. PreferGo selects Go's own
// DNS client over the C library's, which the static Day 6 image doesn't have.
// It sets no timeout: callers must pass a context with a deadline.
func NewResolver() *net.Resolver {
	return &net.Resolver{PreferGo: true}
}
