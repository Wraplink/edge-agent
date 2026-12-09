package origindns

import (
	"context"
	"net/netip"
	"testing"
	"time"
)

func TestGamingDestinationSecurity(t *testing.T) {
	r := GamingResolver{Excluded: []netip.Addr{
		netip.MustParseAddr("8.8.8.8"),
		netip.MustParseAddr("2606:4700::1111"),
	}}
	for _, tc := range []struct {
		ip   string
		want bool
	}{
		{"1.1.1.1", true},
		{"2606:4700::1001", true},
		{"8.8.8.8", false},
		{"::ffff:8.8.8.8", false},
		{"2606:4700::1111", false},
		{"127.0.0.1", false},
		{"10.0.0.1", false},
		{"169.254.169.254", false},
		{"100.64.0.1", false},
		{"192.168.1.1", false},
		{"198.18.0.1", false},
		{"224.0.0.1", false},
		{"0.0.0.0", false},
		{"::", false},
		{"::1", false},
		{"::ffff:127.0.0.1", false},
		{"fc00::1", false},
		{"fe80::1", false},
		{"64:ff9b::a00:1", false},
		{"2002:a00:1::1", false},
		{"2001:db8::1", false},
	} {
		t.Run(tc.ip, func(t *testing.T) {
			if got := r.allowed(netip.MustParseAddr(tc.ip)); got != tc.want {
				t.Fatalf("allowed = %t, want %t", got, tc.want)
			}
		})
	}
}

func TestGamingHostnameValidation(t *testing.T) {
	for _, tc := range []struct {
		name string
		want bool
	}{
		{"login.example.com", true},
		{"xn--bcher-kva.example", true},
		{"localhost", false},
		{"127.0.0.1", false},
		{"::1", false},
		{"example.com:443", false},
		{"https://example.com", false},
		{"a..example.com", false},
		{"-a.example.com", false},
		{"a-.example.com", false},
		{"a_b.example.com", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := validGamingName(tc.name); got != tc.want {
				t.Fatalf("validGamingName = %t, want %t", got, tc.want)
			}
		})
	}
}

func TestGamingCacheHitAndRevalidation(t *testing.T) {
	address := netip.MustParseAddr("1.1.1.1")
	r := GamingResolver{
		Upstreams: []string{"127.0.0.2:53"},
		cache: map[string]gamingCacheEntry{
			"example.com": {address: address, expires: time.Now().Add(time.Minute)},
		},
	}
	// A valid independent upstream is required even for cached lookups.
	r.Upstreams = []string{"1.1.1.1:53"}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	got, err := r.Resolve(ctx, "EXAMPLE.COM.")
	if err != nil || got != "1.1.1.1:443" {
		t.Fatalf("cache hit = %q, %v", got, err)
	}
	r.Excluded = []netip.Addr{address}
	if got, err := r.Resolve(ctx, "example.com"); err == nil || got != "" {
		t.Fatalf("excluded cached address returned: %q, %v", got, err)
	}
	r.Excluded = nil
	r.cache["example.com"] = gamingCacheEntry{address: address, expires: time.Now().Add(-time.Second)}
	if got, err := r.Resolve(ctx, "example.com"); err == nil || got != "" {
		t.Fatalf("expired cached address returned: %q, %v", got, err)
	}
}

func TestGamingCandidateCacheRevalidation(t *testing.T) {
	v4 := netip.MustParseAddr("1.1.1.1")
	v6 := netip.MustParseAddr("2606:4700::1111")
	r := GamingResolver{
		Upstreams: []string{"1.1.1.1:53"},
		candidateCache: map[string]gamingCandidateEntry{
			"example.com": {addresses: []netip.Addr{v4, v6}, expires: time.Now().Add(time.Minute)},
		},
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	got, err := r.ResolveCandidates(ctx, "EXAMPLE.COM.")
	if err != nil || len(got) != 2 || got[0] != "1.1.1.1:443" || got[1] != "[2606:4700::1111]:443" {
		t.Fatalf("candidate cache = %v, %v", got, err)
	}
	r.Excluded = []netip.Addr{v4}
	got, err = r.ResolveCandidates(ctx, "example.com")
	if err != nil || len(got) != 1 || got[0] != "[2606:4700::1111]:443" {
		t.Fatalf("revalidated cache = %v, %v", got, err)
	}
	r.Excluded = []netip.Addr{v4, v6}
	if got, err := r.ResolveCandidates(ctx, "example.com"); err == nil || len(got) != 0 {
		t.Fatalf("excluded candidates returned: %v, %v", got, err)
	}
	r.Excluded = nil
	r.candidateCache["example.com"] = gamingCandidateEntry{addresses: []netip.Addr{v4}, expires: time.Now().Add(-time.Second)}
	if got, err := r.ResolveCandidates(ctx, "example.com"); err == nil || len(got) != 0 {
		t.Fatalf("expired candidates returned: %v, %v", got, err)
	}
}
