package config

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
	"time"
)

// Load promises every invalid variable at once, so one bad deploy is one fix.
func TestLoadReportsEveryBadVariable(t *testing.T) {
	_, err := load(env(map[string]string{
		"PHISHCHECK_MAX_EMAIL_BYTES": "lots",
		"PHISHCHECK_TTL":             "forever",
		"PHISHCHECK_DNS_TIMEOUT":     "-1s",
	}))
	if err == nil {
		t.Fatal("want an error")
	}
	for _, key := range []string{"PHISHCHECK_MAX_EMAIL_BYTES", "PHISHCHECK_TTL", "PHISHCHECK_DNS_TIMEOUT"} {
		if !strings.Contains(err.Error(), key) {
			t.Errorf("error does not mention %s:\n%v", key, err)
		}
	}
}

func TestLogValueRedactsPassword(t *testing.T) {
	cfg, err := load(env(map[string]string{"REDIS_PASSWORD": "hunter2-secret"}))
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	slog.New(slog.NewJSONHandler(&buf, nil)).Info("starting", "config", cfg)
	out := buf.String()
	if strings.Contains(out, "hunter2-secret") {
		t.Fatalf("password leaked into the log line:\n%s", out)
	}
	if !strings.Contains(out, `"redis_password_set":true`) {
		t.Errorf("want redis_password_set:true in:\n%s", out)
	}
}

func env(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestLoadDefaults(t *testing.T) {
	cfg, err := load(env(nil))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.GRPCAddr != ":50051" || cfg.RedisAddr != "localhost:6379" ||
		cfg.MaxEmailBytes != 26214400 || cfg.TTL != 168*time.Hour ||
		cfg.DNSTimeout != 3*time.Second || cfg.TrustedAuthserv != "" {
		t.Errorf("wrong defaults: %+v", cfg)
	}
}

func TestLoadOverrides(t *testing.T) {
	cfg, err := load(env(map[string]string{
		"REDIS_ADDR":                  "redis:6379",
		"PHISHCHECK_TTL":              "24h",
		"PHISHCHECK_TRUSTED_AUTHSERV": "mx.example.com",
	}))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.RedisAddr != "redis:6379" || cfg.TTL != 24*time.Hour || cfg.TrustedAuthserv != "mx.example.com" {
		t.Errorf("overrides not applied: %+v", cfg)
	}
}

func TestLoadRejectsBadValues(t *testing.T) {
	tests := map[string]map[string]string{
		"ttl in days":       {"PHISHCHECK_TTL": "7d"},
		"zero dns timeout":  {"PHISHCHECK_DNS_TIMEOUT": "0s"},
		"negative max size": {"PHISHCHECK_MAX_EMAIL_BYTES": "-1"},
		"size with units":   {"PHISHCHECK_MAX_EMAIL_BYTES": "25MB"},
	}
	for name, vars := range tests {
		t.Run(name, func(t *testing.T) {
			if _, err := load(env(vars)); err == nil {
				t.Errorf("want an error for %v, got nil", vars)
			}
		})
	}
}

// The README used to say "the first word of the header", which copied as
// written ends in a semicolon and trusted nothing (#77).
func TestTrustedAuthserv(t *testing.T) {
	for _, tt := range []struct {
		value, want string
		ok          bool
	}{
		{"", "", true},
		{" ; ", "", true}, // nothing left: the worker warns, as for an empty value
		{"mx.google.com", "mx.google.com", true},
		{"mx.google.com;", "mx.google.com", true},
		{"  mx.google.com ; ", "mx.google.com", true},
		{"spf=pass", "", false}, // the first word of an older Microsoft header
		{"mx.google.com; spf=pass", "", false},
		{"mx.microsoft.com 1", "", false}, // with the version Microsoft adds: would match no header
		{"mx.google.com;mx.microsoft.com", "", false},
		{"mx.google.com,mx.microsoft.com", "", false},
		{`"mx.google.com"`, "", false}, // docker run --env-file keeps the quotes
		{"Authentication-Results:mx.google.com", "", false},
		{"mx.google.com(comment)", "", false},
		{"EXCH_01-a", "EXCH_01-a", true},
		{"mx.m\u00fcller.example", "mx.m\u00fcller.example", true},
	} {
		cfg, err := load(env(map[string]string{"PHISHCHECK_TRUSTED_AUTHSERV": tt.value}))
		if (err == nil) != tt.ok || cfg.TrustedAuthserv != tt.want {
			t.Errorf("%q: got %q, %v; want %q, ok=%v", tt.value, cfg.TrustedAuthserv, err, tt.want, tt.ok)
		}
		if err != nil && !strings.Contains(err.Error(), "PHISHCHECK_TRUSTED_AUTHSERV") {
			t.Errorf("%q: the error doesn't name the variable: %v", tt.value, err)
		}
	}
}
