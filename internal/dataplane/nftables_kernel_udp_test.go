//go:build linux

package dataplane

import (
	"context"
	"errors"
	"net"
	"os"
	"syscall"
	"testing"
	"time"

	"github.com/google/nftables"

	"github.com/wraplink/edge-agent/internal/client"
)

// Run only through scripts/test-kernel-entitlements.sh in an isolated netns.
// A connected UDP socket keeps its 5-tuple across the authorization change.
func TestKernelEstablishedUDPRevocation(t *testing.T) {
	testKernelEstablishedUDPRevocation(t, nftables.TableFamilyIPv4, "udp4", "127.0.0.2", "127.0.0.3", "127.0.0.1")
}

func TestKernelEstablishedUDPRevocationIPv6(t *testing.T) {
	testKernelEstablishedUDPRevocation(t, nftables.TableFamilyIPv6, "udp6", "fd42::2", "fd42::3", "::1")
}

func testKernelEstablishedUDPRevocation(t *testing.T, family nftables.TableFamily, network, source, edge, origin string) {
	t.Helper()
	if os.Getenv("WRAPLINK_KERNEL_TEST") != "1" {
		t.Skip("requires isolated network namespace")
	}
	if os.Geteuid() != 0 {
		t.Skip("requires root or CAP_NET_ADMIN")
	}
	ctx := context.Background()
	n, err := newNFT(family, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := n.ReplaceAllowedSources(ctx, true, []client.AccessGrant{{
		ClientIP: source, ExpiresAt: time.Now().Add(time.Minute),
	}}); err != nil {
		t.Fatal(err)
	}
	lease := client.Lease{
		ID: "kernel-udp-revocation", Address: edge,
		DestinationIP: origin, Protocol: "udp",
	}
	if err := n.AddRoute(ctx, lease); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = n.RemoveRoute(ctx, lease) }()

	listener, err := net.ListenUDP(network, &net.UDPAddr{IP: net.ParseIP(origin), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	port := listener.LocalAddr().(*net.UDPAddr).Port
	sender, err := net.DialUDP(network,
		&net.UDPAddr{IP: net.ParseIP(source)},
		&net.UDPAddr{IP: net.ParseIP(edge), Port: port})
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()

	sendAndExpect := func(payload string, allowed bool) {
		t.Helper()
		if _, err := sender.Write([]byte(payload)); err != nil {
			if !allowed && errors.Is(err, syscall.EPERM) {
				return
			}
			t.Fatalf("send UDP packet: %v", err)
		}
		if err := listener.SetReadDeadline(time.Now().Add(500 * time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 64)
		nRead, _, err := listener.ReadFromUDP(buf)
		if allowed {
			if err != nil || string(buf[:nRead]) != payload {
				t.Fatalf("authorized UDP packet not delivered: %q, %v", buf[:nRead], err)
			}
		} else if err == nil {
			t.Fatalf("revoked UDP packet delivered: %q", buf[:nRead])
		} else if timeout, ok := err.(net.Error); !ok || !timeout.Timeout() {
			t.Fatalf("expected packet drop timeout, got: %v", err)
		}
	}
	sendAndExpect("before-revoke", true)
	if err := n.ReplaceAllowedSources(ctx, true, nil); err != nil {
		t.Fatal(err)
	}
	sendAndExpect("after-revoke", false)
}
