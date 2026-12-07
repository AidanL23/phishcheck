// Package dnstest provides a fake DNS resolver for tests. It is a normal
// package, not a _test.go file, so tests in other packages can import it.
package dnstest

import (
	"context"
	"errors"
	"net"
	"slices"
	"strings"
)

// Resolver answers lookups from maps keyed by the exact name queried. The zero
// value is ready to use and reports every name as not found.
type Resolver struct {
	MX    map[string][]*net.MX
	TXT   map[string][]string
	Hosts map[string][]string
	Err   map[string]error // checked first; fails every lookup type for the name
}

// LookupMX returns the MX records configured for name.
func (r *Resolver) LookupMX(ctx context.Context, name string) ([]*net.MX, error) {
	return lookup(ctx, r.Err, r.MX, name)
}

// LookupTXT returns the TXT records configured for name.
func (r *Resolver) LookupTXT(ctx context.Context, name string) ([]string, error) {
	return lookup(ctx, r.Err, r.TXT, name)
}

// LookupHost returns the addresses configured for host.
func (r *Resolver) LookupHost(ctx context.Context, host string) ([]string, error) {
	return lookup(ctx, r.Err, r.Hosts, host)
}

// lookup is shared by all three methods so they fail the same way.
func lookup[T any](ctx context.Context, errs map[string]error, records map[string][]T, name string) ([]T, error) {
	// Like the real resolver, an expired context fails before any answer.
	if err := ctx.Err(); err != nil {
		return nil, &net.DNSError{
			Err:       err.Error(),
			Name:      name,
			IsTimeout: errors.Is(err, context.DeadlineExceeded),
		}
	}
	// Rules query "example.com."; fixtures are written without the dot.
	name = strings.TrimSuffix(name, ".")
	if err := errs[name]; err != nil {
		return nil, err
	}
	// net.Resolver reports "name does not exist" and "name has no record of
	// this type" the same way (IsNotFound), so the fake does too.
	if len(records[name]) == 0 {
		return nil, NotFound(name)
	}
	// Clone so a caller that sorts or edits the slice can't change the fixture.
	return slices.Clone(records[name]), nil
}

// NotFound is the error the real resolver returns for a missing name or record.
func NotFound(name string) error {
	return &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
}

// Timeout is a lookup that timed out, for use in Resolver.Err.
func Timeout(name string) error {
	return &net.DNSError{Err: "i/o timeout", Name: name, IsTimeout: true, IsTemporary: true}
}
