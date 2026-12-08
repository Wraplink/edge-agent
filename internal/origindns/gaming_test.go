package origindns

import (
	"net/netip"
	"testing"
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
