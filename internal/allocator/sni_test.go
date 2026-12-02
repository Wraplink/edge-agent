package allocator

import (
	"context"
	"testing"
)

func TestSNIAddressSelectionWithRouteInventory(t *testing.T) {
	const routeIP = "192.0.2.10"
	const sharedIP = "192.0.2.20"
	for _, tt := range []struct {
		name      string
		addresses []string
		want      string
	}{
		{"separate addresses", []string{routeIP, sharedIP}, sharedIP},
		{"shared address", []string{routeIP}, routeIP},
	} {
		t.Run(tt.name, func(t *testing.T) {
			sni := NewSNI(tt.addresses, []string{routeIP})
			if len(sni.addresses) != 1 || sni.addresses[0] != tt.want {
				t.Fatalf("SNI pool = %v, want [%s]", sni.addresses, tt.want)
			}
			result, err := sni.Allocate(context.Background(), "game.example")
			if err != nil || result.Address != tt.want {
				t.Fatalf("SNI allocation = %+v, %v, want %s", result, err, tt.want)
			}
		})
	}
}
