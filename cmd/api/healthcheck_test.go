package main

import "testing"

func TestProbeAddr(t *testing.T) {
	tests := []struct {
		listen, want string
	}{
		{":50051", "127.0.0.1:50051"},
		{"0.0.0.0:50051", "127.0.0.1:50051"},
		{"[::]:50051", "127.0.0.1:50051"},
		{"127.0.0.1:50061", "127.0.0.1:50061"},
		{"[::1]:50051", "[::1]:50051"},
		{"api:50051", "api:50051"},
	}
	for _, tt := range tests {
		got, err := probeAddr(tt.listen)
		if err != nil || got != tt.want {
			t.Errorf("probeAddr(%q) = %q, %v; want %q, nil", tt.listen, got, err, tt.want)
		}
	}

	for _, bad := range []string{"50051", "", "localhost"} {
		if got, err := probeAddr(bad); err == nil {
			t.Errorf("probeAddr(%q) = %q, nil; want an error", bad, got)
		}
	}
}
