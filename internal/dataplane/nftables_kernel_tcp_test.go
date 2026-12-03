//go:build linux

package dataplane

import (
	"context"
	"net"
	"os"
	"testing"
	"time"

	"github.com/google/nftables"

	"github.com/wraplink/edge-agent/internal/client"
)

// Run only in an isolated Linux network namespace with CAP_NET_ADMIN.
// The same established TCP socket must stop delivering bytes after revocation.
func TestKernelEstablishedTCPRevocation(t *testing.T) {
	testKernelEstablishedTCPRevocation(t, nftables.TableFamilyIPv4, "tcp4", "127.0.0.2", "127.0.0.3", "127.0.0.1")
}

func TestKernelEstablishedTCPRevocationIPv6(t *testing.T) {
	testKernelEstablishedTCPRevocation(t, nftables.TableFamilyIPv6, "tcp6", "fd42::2", "fd42::3", "::1")
}

func testKernelEstablishedTCPRevocation(t *testing.T, family nftables.TableFamily, network, source, edge, origin string) {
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
		ClientIP:  source,
		ExpiresAt: time.Now().Add(time.Minute),
	}}); err != nil {
		t.Fatal(err)
	}
	lease := client.Lease{
		ID: "kernel-tcp-revocation", Address: edge,
		DestinationIP: origin, Protocol: "tcp",
	}
	if err := n.AddRoute(ctx, lease); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = n.RemoveRoute(ctx, lease) }()

	listener, err := net.ListenTCP(network, &net.TCPAddr{IP: net.ParseIP(origin)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	port := listener.Addr().(*net.TCPAddr).Port
	sender, err := net.DialTCP(network,
		&net.TCPAddr{IP: net.ParseIP(source)},
		&net.TCPAddr{IP: net.ParseIP(edge), Port: port})
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	receiver, err := listener.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	defer receiver.Close()

	if _, err := sender.Write([]byte("before")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 32)
	if err := receiver.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	count, err := receiver.Read(buf)
	if err != nil || string(buf[:count]) != "before" {
		t.Fatalf("authorized TCP data not received: %q, %v", buf[:count], err)
	}

	if err := n.ReplaceAllowedSources(ctx, true, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := sender.Write([]byte("after")); err != nil {
		// A revoked connection may fail immediately; this is acceptable.
		return
	}
	if err := receiver.SetReadDeadline(time.Now().Add(500 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	count, err = receiver.Read(buf)
	if err == nil && count > 0 {
		t.Fatalf("revoked TCP data delivered: %q", buf[:count])
	}
	if err == nil {
		t.Fatal("unexpected successful read after revocation")
	}
}
