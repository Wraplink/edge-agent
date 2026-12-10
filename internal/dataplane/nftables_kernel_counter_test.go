//go:build linux

package dataplane

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"time"

	"github.com/wraplink/edge-agent/internal/client"
	"github.com/wraplink/edge-agent/internal/usage"
	"net"
	"os"
	"testing"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/google/uuid"
	"golang.org/x/sys/unix"
)

func TestKernelRouteCounterSurvivesRuleRemoval(t *testing.T) {
	if os.Getenv("WRAPLINK_KERNEL_TEST") != "1" {
		t.Skip("requires an isolated network namespace")
	}
	if os.Geteuid() != 0 {
		t.Skip("requires CAP_NET_ADMIN")
	}

	conn := &nftables.Conn{}
	table := conn.AddTable(&nftables.Table{Family: nftables.TableFamilyIPv4, Name: "wraplink_counter_test"})
	defer func() {
		conn.DelTable(table)
		if err := conn.Flush(); err != nil {
			t.Errorf("remove test table: %v", err)
		}
	}()
	// A loopback OUTPUT rule isolates counter lifetime from route topology.
	chain := conn.AddChain(&nftables.Chain{
		Table: table, Name: "probe", Type: nftables.ChainTypeFilter,
		Hooknum: nftables.ChainHookOutput, Priority: nftables.ChainPriorityFilter,
	})
	counter := &nftables.CounterObj{Table: table, Name: "route_probe"}
	conn.AddObject(counter)
	conn.AddRule(&nftables.Rule{Table: table, Chain: chain, Exprs: []expr.Any{
		&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.IPPROTO_UDP}},
		&expr.Objref{Type: int(nftables.ObjTypeCounter), Name: counter.Name},
	}})
	if err := conn.Flush(); err != nil {
		t.Fatal(err)
	}

	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	send := func() {
		t.Helper()
		if _, err := socket.WriteToUDP([]byte("count me"), socket.LocalAddr().(*net.UDPAddr)); err != nil {
			t.Fatal(err)
		}
	}
	read := func() *nftables.CounterObj {
		t.Helper()
		object, err := conn.GetObject(counter)
		if err != nil {
			t.Fatal(err)
		}
		value, ok := object.(*nftables.CounterObj)
		if !ok {
			t.Fatalf("unexpected counter type %T", object)
		}
		return value
	}

	send()
	before := read()
	if before.Packets != 1 || before.Bytes == 0 {
		t.Fatalf("unexpected initial counter value: %+v", before)
	}
	conn.FlushChain(chain)
	if err := conn.Flush(); err != nil {
		t.Fatal(err)
	}
	send()
	after := read()
	if after.Packets != before.Packets || after.Bytes != before.Bytes {
		t.Fatalf("counter changed after detaching its rule: before=%+v after=%+v", before, after)
	}
	conn.DeleteObject(counter)
	if err := conn.Flush(); err != nil {
		t.Fatalf("delete sampled counter: %v", err)
	}
}

func TestKernelRouteUsageReconcilesGrantOwnership(t *testing.T) {
	testKernelRouteUsageReconcilesGrantOwnership(t, nftables.TableFamilyIPv4, "192.0.2.1", "198.51.100.1", "203.0.113.1")
}

func TestKernelRouteUsageReconcilesGrantOwnershipIPv6(t *testing.T) {
	testKernelRouteUsageReconcilesGrantOwnership(t, nftables.TableFamilyIPv6, "2001:db8::1", "2001:db8::2", "2001:db8::3")
}

func testKernelRouteUsageReconcilesGrantOwnership(t *testing.T, family nftables.TableFamily, source, edge, origin string) {
	t.Helper()
	if os.Getenv("WRAPLINK_KERNEL_TEST") != "1" || os.Geteuid() != 0 {
		t.Skip("requires CAP_NET_ADMIN in an isolated network namespace")
	}
	n, err := newNFT(family, false)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		n.conn.DelTable(n.table)
		if err := n.conn.Flush(); err != nil {
			t.Errorf("remove test table: %v", err)
		}
	}()
	ctx := context.Background()
	n.usageEnabled = true
	grant := client.AccessGrant{EntitlementID: "11111111-1111-4111-8111-111111111111", ClientIP: source, ExpiresAt: time.Now().Add(time.Minute)}
	if err := n.ReplaceAllowedSources(ctx, true, []client.AccessGrant{grant}); err != nil {
		t.Fatal(err)
	}
	n.routes["test"] = &routeState{lease: client.Lease{Address: edge, DestinationIP: origin,
		Protocol: "tcp_udp", DestinationPortStart: 443, DestinationPortEnd: 443}}
	outbox, err := usage.OpenOutbox(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := n.SampleRouteUsage(ctx, outbox, "edge-test"); err != nil {
		t.Fatal(err)
	}
	countRules := func(want int) {
		t.Helper()
		rules, err := n.routeUsageRules()
		if err != nil || len(rules) != want {
			t.Fatalf("accounting rules = %d, want %d, error = %v", len(rules), want, err)
		}
	}
	countRules(4)
	grant.EntitlementID = "22222222-2222-4222-8222-222222222222"
	if err := n.ReplaceAllowedSources(ctx, true, []client.AccessGrant{grant}); err != nil {
		t.Fatal(err)
	}
	countRules(0)
	if err := n.SampleRouteUsage(ctx, outbox, "edge-test"); err != nil {
		t.Fatal(err)
	}
	countRules(4)
	objects, err := n.conn.GetObjects(n.table)
	if err != nil || len(objects) != 4 {
		t.Fatalf("counter objects = %d, want 4, error = %v", len(objects), err)
	}
}

func TestKernelRouteUsageTrafficPeer(t *testing.T) {
	role := os.Getenv("WRAPLINK_USAGE_TRAFFIC_PEER")
	switch role {
	case "origin-tcp":
		listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.ParseIP("198.19.0.2"), Port: 47891})
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		_ = listener.SetDeadline(time.Now().Add(5 * time.Second))
		fmt.Println("usage origin ready")
		conn, err := listener.AcceptTCP()
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		payload := make([]byte, 5)
		if _, err := io.ReadFull(conn, payload); err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Write(payload); err != nil {
			t.Fatal(err)
		}
		if n, err := conn.Read(payload); n != 0 || err == nil {
			t.Fatalf("TCP write above quota reached the origin: %d bytes, %v", n, err)
		}
	case "client-tcp":
		conn, err := net.DialTimeout("tcp4", "198.18.0.1:47891", 3*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := conn.Write([]byte("quota")); err != nil {
			t.Fatal(err)
		}
		payload := make([]byte, 5)
		if _, err := io.ReadFull(conn, payload); err != nil || string(payload) != "quota" {
			t.Fatalf("authorized TCP echo = %q, %v", payload, err)
		}
		if _, err := conn.Write(make([]byte, 600)); err != nil {
			t.Fatal(err)
		}
		if n, err := conn.Read(payload); n != 0 || err == nil {
			t.Fatalf("unexpected TCP reply: %d bytes, %v", n, err)
		}
	case "origin":
		conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("198.19.0.2"), Port: 47891})
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		fmt.Println("usage origin ready")
		for range 2 {
			buf := make([]byte, 64)
			n, remote, err := conn.ReadFromUDP(buf)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := conn.WriteToUDP(buf[:n], remote); err != nil {
				t.Fatal(err)
			}
		}
	case "client":
		ip := net.ParseIP(os.Getenv("WRAPLINK_USAGE_TARGET"))
		conn, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: ip, Port: 47891})
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		message := os.Getenv("WRAPLINK_USAGE_PAYLOAD")
		if message == "" {
			message = "usage"
		}
		if _, err := conn.Write([]byte(message)); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 64)
		n, err := conn.Read(buf)
		if os.Getenv("WRAPLINK_USAGE_EXPECT_DROP") == "1" {
			if failure, ok := err.(net.Error); !ok || !failure.Timeout() {
				t.Fatalf("expected no reply, got %q: %v", buf[:n], err)
			}
			return
		}
		if err != nil || string(buf[:n]) != message {
			t.Fatalf("probe reply = %q, err = %v", buf[:n], err)
		}
	default:
		t.Skip("traffic helper")
	}
}

func TestKernelRouteUsageCountsOnlyForwardedDNAT(t *testing.T) { verifyKernelRouteDNAT(t, false) }

func TestKernelStrictRouteDNATStopsAtAllowance(t *testing.T) { verifyKernelRouteDNAT(t, true) }

func verifyKernelRouteDNAT(t *testing.T, strict bool) {
	t.Helper()
	if os.Getenv("WRAPLINK_KERNEL_TEST") != "1" || os.Geteuid() != 0 {
		t.Skip("requires CAP_NET_ADMIN and isolated network namespaces")
	}
	forwarding, err := os.ReadFile("/proc/sys/net/ipv4/ip_forward")
	if err != nil || strings.TrimSpace(string(forwarding)) != "1" {
		t.Skip("requires IPv4 forwarding in the isolated namespace")
	}
	run := func(args ...string) {
		t.Helper()
		if output, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %v: %s", args, err, output)
		}
	}
	for _, peer := range []struct{ name, edge, remote, network string }{
		{"usage-client", "wlc-edge", "wlc-peer", "198.18.0"},
		{"usage-origin", "wlo-edge", "wlo-peer", "198.19.0"},
	} {
		run("netns", "add", peer.name)
		t.Cleanup(func() { _ = exec.Command("ip", "netns", "del", peer.name).Run() })
		run("link", "add", peer.edge, "type", "veth", "peer", "name", peer.remote)
		t.Cleanup(func() { _ = exec.Command("ip", "link", "del", peer.edge).Run() })
		run("link", "set", peer.remote, "netns", peer.name)
		run("addr", "add", peer.network+".1/24", "dev", peer.edge)
		run("link", "set", peer.edge, "up")
		run("-n", peer.name, "addr", "add", peer.network+".2/24", "dev", peer.remote)
		run("-n", peer.name, "link", "set", peer.remote, "up")
		run("-n", peer.name, "route", "add", "default", "via", peer.network+".1")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	n, err := NewNFT()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		n.conn.DelTable(n.table)
		_ = n.conn.Flush()
	}()
	n.usageEnabled = !strict
	if strict {
		if err := n.enableRouteQuota([]string{"198.18.0.1"}); err != nil {
			t.Fatal(err)
		}
	}
	grant := client.AccessGrant{EntitlementID: "11111111-1111-4111-8111-111111111111", ClientIP: "198.18.0.2", ExpiresAt: time.Now().Add(time.Minute)}
	if err := n.ReplaceAllowedSources(ctx, true, []client.AccessGrant{grant}); err != nil {
		t.Fatal(err)
	}
	lease := client.Lease{ID: "usage-route", Type: "route", Address: "198.18.0.1",
		DestinationIP: "198.19.0.2", Protocol: "tcp_udp", DestinationPortStart: 47891, DestinationPortEnd: 47891}
	if err := n.AddRoute(ctx, lease); err != nil {
		t.Fatal(err)
	}
	reservation := uuid.New()
	if strict {
		matches := [][]expr.Any{
			n.routeUsageMatch(lease, grant.ClientIP, "udp", false),
			n.routeUsageMatch(lease, grant.ClientIP, "udp", true),
			n.routeUsageMatch(lease, grant.ClientIP, "tcp", false),
			n.routeUsageMatch(lease, grant.ClientIP, "tcp", true),
		}
		if err := installRouteQuota(n.table, n.quotaChain, reservation, 100, time.Now().Add(20*time.Second), matches, []bool{false, true, false, true}, false); err != nil {
			t.Fatal(err)
		}
	}

	outbox, err := usage.OpenOutbox(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if !strict {
		if err := n.SampleRouteUsage(ctx, outbox, "edge-test"); err != nil {
			t.Fatal(err)
		}
	}

	origin := exec.CommandContext(ctx, "ip", "netns", "exec", "usage-origin", os.Args[0], "-test.run=^TestKernelRouteUsageTrafficPeer$")
	origin.Env = append(os.Environ(), "WRAPLINK_USAGE_TRAFFIC_PEER=origin")
	stdout, err := origin.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	origin.Stderr = os.Stderr
	if err := origin.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = origin.Process.Kill(); _ = origin.Wait() }()
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil || strings.TrimSpace(line) != "usage origin ready" {
		t.Fatalf("origin startup = %q, err = %v", line, err)
	}
	probeRoute := func(target string, drop bool) {
		t.Helper()
		probe := exec.CommandContext(ctx, "ip", "netns", "exec", "usage-client", os.Args[0], "-test.run=^TestKernelRouteUsageTrafficPeer$")
		probe.Env = append(os.Environ(), "WRAPLINK_USAGE_TRAFFIC_PEER=client", "WRAPLINK_USAGE_TARGET="+target)
		if strict {
			probe.Env = append(probe.Env, "WRAPLINK_USAGE_PAYLOAD=0123456789012345678901")
		}
		if drop {
			probe.Env = append(probe.Env, "WRAPLINK_USAGE_EXPECT_DROP=1")
		}
		if output, err := probe.CombinedOutput(); err != nil {
			t.Fatalf("send traffic to %s: %v: %s", target, err, output)
		}
	}
	probeRoute("198.18.0.1", false)
	probeRoute("198.19.0.2", false)
	if strict {
		probeRoute("198.18.0.1", true)
		if err := n.freezeQuotaRules(); err != nil {
			t.Fatal(err)
		}
		probeRoute("198.18.0.1", true)
		restarted, err := NewNFT()
		if err != nil {
			t.Fatal(err)
		}
		if err = restarted.enableRouteQuota(nil); err != nil {
			t.Fatal(err)
		}
		probeRoute("198.18.0.1", true)
		up, down, err := stopRouteQuota(restarted.table, reservation, 100, false)
		if err != nil || up != 50 || down != 50 {
			t.Fatalf("wrong post-restart counters: %d/%d %v", up, down, err)
		}
		verifyKernelStrictTCPRoute(t, ctx, restarted, lease, grant.ClientIP)
		return
	}
	if err := n.SampleRouteUsage(ctx, outbox, "edge-test"); err != nil {
		t.Fatal(err)
	}
	reports, err := outbox.Pending()
	const packetBytes uint64 = 20 + 8 + uint64(len("usage"))
	if err != nil || len(reports) != 1 || reports[0].EntitlementID != grant.EntitlementID ||
		reports[0].UploadedBytes != packetBytes || reports[0].DownloadedBytes != packetBytes {
		t.Fatalf("reports = %+v, want one routed bidirectional exchange, err = %v", reports, err)
	}
}

func verifyKernelStrictTCPRoute(t *testing.T, ctx context.Context, n *NFT, lease client.Lease, ip string) {
	t.Helper()
	id := uuid.New()
	const allowance = 512
	matches := [][]expr.Any{n.routeUsageMatch(lease, ip, "tcp", false), n.routeUsageMatch(lease, ip, "tcp", true)}
	if err := installRouteQuota(n.table, n.quotaChain, id, allowance, time.Now().Add(20*time.Second), matches, []bool{false, true}, false); err != nil {
		t.Fatal(err)
	}
	peer := func(namespace, role string) *exec.Cmd {
		cmd := exec.CommandContext(ctx, "ip", "netns", "exec", namespace, os.Args[0], "-test.run=^TestKernelRouteUsageTrafficPeer$")
		cmd.Env = append(os.Environ(), "WRAPLINK_USAGE_TRAFFIC_PEER="+role)
		return cmd
	}
	origin := peer("usage-origin", "origin-tcp")
	stdout, err := origin.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	origin.Stderr = os.Stderr
	if err := origin.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = origin.Process.Kill(); _ = origin.Wait() }()
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil || strings.TrimSpace(line) != "usage origin ready" {
		t.Fatalf("TCP origin startup = %q, err = %v", line, err)
	}
	if output, err := peer("usage-client", "client-tcp").CombinedOutput(); err != nil {
		t.Fatalf("TCP client: %v: %s", err, output)
	}
	if err := origin.Wait(); err != nil {
		t.Fatalf("TCP origin: %v", err)
	}
	up, down, err := stopRouteQuota(n.table, id, allowance, false)
	if err != nil || up == 0 || down == 0 || up+down > allowance {
		t.Fatalf("TCP admitted counters: %d/%d %v", up, down, err)
	}
}
