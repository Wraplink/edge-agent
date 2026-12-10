package gamingprobe

import (
	"context"
	"net/netip"
	"testing"
	"time"
)

func TestDNSInvalidConfiguration(t *testing.T) {
	ip := netip.MustParseAddr("192.0.2.1")
	for _, tc := range []struct {
		name     string
		resolver string
		domain   string
		expected []netip.Addr
		timeout  time.Duration
	}{
		{"empty expected", "127.0.0.1:53", "example.test", nil, time.Second},
		{"empty domain", "127.0.0.1:53", "", []netip.Addr{ip}, time.Second},
		{"invalid resolver", "localhost:53", "example.test", []netip.Addr{ip}, time.Second},
		{"invalid port", "127.0.0.1:54", "example.test", []netip.Addr{ip}, time.Second},
		{"invalid timeout", "127.0.0.1:53", "example.test", []netip.Addr{ip}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := DNS(context.Background(), tc.resolver, tc.domain, tc.expected, tc.timeout); err == nil {
				t.Fatal("expected configuration error")
			}
		})
	}
}

func TestSNIInvalidConfiguration(t *testing.T) {
	ip := netip.MustParseAddr("192.0.2.1")
	for _, tc := range []struct {
		name    string
		edge    netip.Addr
		domain  string
		body    string
		timeout time.Duration
	}{
		{"invalid edge", netip.Addr{}, "example.test", "ok", time.Second},
		{"invalid domain", ip, "example.test/path", "ok", time.Second},
		{"empty body", ip, "example.test", "", time.Second},
		{"invalid timeout", ip, "example.test", "ok", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := SNI(context.Background(), tc.edge, tc.domain, tc.body, tc.timeout); err == nil {
				t.Fatal("expected configuration error")
			}
		})
	}
}

func TestCanceledProbes(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	ip := netip.MustParseAddr("192.0.2.1")
	if err := DNS(ctx, "127.0.0.1:53", "example.test", []netip.Addr{ip}, time.Second); err == nil {
		t.Fatal("canceled DNS probe succeeded")
	}
	if err := SNI(ctx, ip, "example.test", "ok", time.Second); err == nil {
		t.Fatal("canceled SNI probe succeeded")
	}
}
