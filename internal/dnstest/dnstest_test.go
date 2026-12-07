package dnstest_test

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/AidanL23/phishcheck/internal/dnstest"
	"github.com/AidanL23/phishcheck/internal/rules"
)

// The build fails if the fake drifts from the interface the rules use.
var _ rules.Resolver = (*dnstest.Resolver)(nil)

func TestResolver(t *testing.T) {
	r := &dnstest.Resolver{
		MX:    map[string][]*net.MX{"ok.test": {{Host: "mx.ok.test.", Pref: 10}}},
		TXT:   map[string][]string{"ok.test": {"v=spf1 -all"}},
		Hosts: map[string][]string{"ok.test": {"192.0.2.1"}},
		Err:   map[string]error{"slow.test": dnstest.Timeout("slow.test")},
	}
	expired, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()

	tests := []struct {
		name         string
		ctx          context.Context
		domain       string
		wantNotFound bool
		wantTimeout  bool
	}{
		{name: "configured", ctx: context.Background(), domain: "ok.test"},
		{name: "unknown name", ctx: context.Background(), domain: "missing.test", wantNotFound: true},
		{name: "injected error", ctx: context.Background(), domain: "slow.test", wantTimeout: true},
		{name: "expired context", ctx: expired, domain: "ok.test", wantTimeout: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// All three methods must behave the same way.
			mx, mxErr := r.LookupMX(tt.ctx, tt.domain)
			txt, txtErr := r.LookupTXT(tt.ctx, tt.domain)
			hosts, hostErr := r.LookupHost(tt.ctx, tt.domain)

			wantRecords := 1
			if tt.wantNotFound || tt.wantTimeout {
				wantRecords = 0
			}
			if len(mx) != wantRecords || len(txt) != wantRecords || len(hosts) != wantRecords {
				t.Errorf("records: MX %d, TXT %d, hosts %d; want %d each", len(mx), len(txt), len(hosts), wantRecords)
			}

			for method, err := range map[string]error{"MX": mxErr, "TXT": txtErr, "Host": hostErr} {
				if !tt.wantNotFound && !tt.wantTimeout {
					if err != nil {
						t.Errorf("%s: unexpected error %v", method, err)
					}
					continue
				}
				var dnsErr *net.DNSError
				if !errors.As(err, &dnsErr) {
					t.Errorf("%s: error %v is not a *net.DNSError", method, err)
					continue
				}
				if dnsErr.IsNotFound != tt.wantNotFound || dnsErr.IsTimeout != tt.wantTimeout {
					t.Errorf("%s: IsNotFound=%v IsTimeout=%v", method, dnsErr.IsNotFound, dnsErr.IsTimeout)
				}
			}
		})
	}
}
