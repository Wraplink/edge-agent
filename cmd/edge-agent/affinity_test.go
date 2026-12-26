package main

import (
	"slices"
	"testing"

	"github.com/wraplink/edge-agent/internal/config"
)

func TestSNIFamilyAdvertisements(t *testing.T) {
	addresses := []string{"192.0.2.1", "2001:db8::1", "192.0.2.2"}
	for _, tc := range []struct {
		cfg  config.SNIConfig
		want []string
	}{
		{config.SNIConfig{ListenAddress: "0.0.0.0:443"}, []string{addresses[0], addresses[2]}},
		{config.SNIConfig{ListenAddresses: []string{"192.0.2.1:443", "[2001:db8::1]:443"}}, addresses[:2]},
		{config.SNIConfig{ListenAddresses: []string{"[2001:db8::1]:443"}}, addresses[1:2]},
	} {
		if got := sniListenerAddresses(tc.cfg, addresses); !slices.Equal(got, tc.want) {
			t.Fatalf("advertised %v, want %v", got, tc.want)
		}
	}
}
