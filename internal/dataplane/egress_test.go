package dataplane

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/wraplink/edge-agent/internal/client"
	"github.com/wraplink/edge-agent/internal/config"
)

func TestRouteEgressUsesLatestAssignedAddress(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "calls")
	t.Setenv("PATH", dir)
	t.Setenv("EGRESS_CALLS", path)
	if err := os.WriteFile(filepath.Join(dir, "bash"), []byte("#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$EGRESS_CALLS\"\n"), 0700); err != nil {
		t.Fatal(err)
	}
	manager := &Manager{}
	manager.ConfigureRouteEgress(true, map[string]config.RouteEgressConfig{
		"192.0.2.2": {Interface: "eth2", Gateway: "192.0.2.1", Table: 10102, RulePriority: 11002},
		"192.0.2.3": {Interface: "eth3", Gateway: "192.0.2.1", Table: 10103, RulePriority: 11003},
	}, []string{"192.0.2.2", "192.0.2.3", "192.0.2.4"})
	if err := manager.prepareEgress(context.Background(), "192.0.2.5"); err == nil {
		t.Fatal("accepted address outside route inventory")
	}
	for _, address := range []string{"192.0.2.2", "192.0.2.3", "192.0.2.4"} {
		if err := manager.prepareEgress(context.Background(), address); err != nil {
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	want := "-s -- apply 192.0.2.2 eth2 192.0.2.1 10102 11002\n-s -- apply 192.0.2.3 eth3 192.0.2.1 10103 11003\n-s -- apply 192.0.2.4    \n"
	if string(got) != want {
		t.Fatalf("helper calls = %q, want %q", got, want)
	}
}

func TestRouteEgressFailurePreventsDataplaneInstall(t *testing.T) {
	unavailable := errors.New("egress unavailable")
	manager := &Manager{prepareEgress: func(context.Context, string) error { return unavailable }}
	err := manager.Apply(context.Background(), client.Lease{
		ID: "lease-1", Type: "route", Address: "192.0.2.2",
		DestinationIP: "198.51.100.2", Protocol: "tcp_udp", Generation: 2,
	})
	if !errors.Is(err, unavailable) {
		t.Fatalf("Apply returned %v, want %v", err, unavailable)
	}
}
