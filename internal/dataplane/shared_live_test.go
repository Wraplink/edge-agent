//go:build linux

package dataplane

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/wraplink/edge-agent/internal/client"
	"github.com/wraplink/edge-agent/internal/sniproxy"
	"github.com/wraplink/edge-agent/internal/usage"
)

// These nodes use a real Backend reservation ledger. Run each case in a
// separate container, and release the traffic generator on the ready files.
func TestLiveSharedQuotaNode(t *testing.T) {
	role := os.Getenv("WRAPLINK_LIVE_QUOTA_ROLE")
	if role == "" {
		t.Skip("requires the isolated shared-quota lab")
	}
	work := os.Getenv("WRAPLINK_LIVE_QUOTA_WORK")
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	api := usage.Client{URL: os.Getenv("WRAPLINK_LIVE_QUOTA_BACKEND"), AgentToken: os.Getenv("WRAPLINK_LIVE_QUOTA_TOKEN")}
	grant := client.AccessGrant{
		ConnectionMode: os.Getenv("WRAPLINK_LIVE_QUOTA_MODE"),
		ClientIP:       os.Getenv("WRAPLINK_LIVE_QUOTA_SNI_CLIENT"), EntitlementID: os.Getenv("WRAPLINK_LIVE_QUOTA_ENTITLEMENT"),
		SubscriptionID: os.Getenv("WRAPLINK_LIVE_QUOTA_SUBSCRIPTION"), ExpiresAt: time.Now().Add(time.Minute),
	}
	journal := role
	switch role {
	case "recover", "lost-start", "lose-counters":
		journal = "route"
	case "recover-sni":
		journal = "sni"
	}
	outbox, err := usage.OpenOutbox(filepath.Join(work, journal))
	if err != nil {
		t.Fatal(err)
	}
	switch role {
	case "sni":
		access := &sniproxy.Authorizer{}
		if err := access.Replace(true, []client.AccessGrant{grant}); err != nil {
			t.Fatal(err)
		}
		p := &sniproxy.Proxy{
			Access: access, SharedForwarder: func(ctx context.Context, ip, subscription string) (func(io.Writer, []byte, bool) (int, error), func()) {
				return api.NewSNIForwarder(ctx, outbox, os.Getenv("WRAPLINK_LIVE_QUOTA_AGENT"), ip, subscription)
			},
		}
		if grant.ConnectionMode == "gaming" {
			p.GamingResolve = func(context.Context, string) (string, error) {
				return os.Getenv("WRAPLINK_LIVE_QUOTA_ORIGIN"), nil
			}
			p.ReplacePolicy(nil, map[string]string{}, true)
		} else if err := p.Register("echo.test", os.Getenv("WRAPLINK_LIVE_QUOTA_ORIGIN")); err != nil {
			t.Fatal(err)
		}
		listener, err := net.Listen("tcp", ":8443")
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		go func() { _ = p.Serve(ctx, listener) }()
		writeLiveQuotaFile(t, work, "sni.ready", "")
		for {
			if os.Getenv("WRAPLINK_LIVE_QUOTA_DEFER_SNI") == "" {
				if err := api.FlushSNIAllowances(ctx, outbox, os.Getenv("WRAPLINK_LIVE_QUOTA_AGENT")); err != nil {
					t.Log(err)
				}
			}
			if _, err := os.Stat(filepath.Join(work, "stop")); err == nil {
				break
			}
			select {
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			case <-time.After(100 * time.Millisecond):
			}
		}
	case "route":
		runLiveQuotaRoute(t, ctx, work, api, outbox, grant)
	case "recover":
		n, err := newNFT(liveFamily(), false)
		if err != nil {
			t.Fatal(err)
		}
		if err := n.enableRouteQuota(nil); err != nil {
			t.Fatal(err)
		}
		agent := os.Getenv("WRAPLINK_LIVE_QUOTA_AGENT")
		if err := finishLiveRouteQuota(t, ctx, work, api, outbox, n, agent); err != nil {
			t.Fatal(err)
		}
	case "lost-start", "lose-counters":
		n, err := newNFT(liveFamily(), false)
		if err != nil {
			t.Fatal(err)
		}
		if err := n.enableRouteQuota(nil); err != nil {
			t.Fatal(err)
		}
		agent := os.Getenv("WRAPLINK_LIVE_QUOTA_AGENT")
		if role == "lost-start" {
			lease := liveQuotaLease()
			if err := n.ReplaceAllowedSources(ctx, true, []client.AccessGrant{grant}); err != nil {
				t.Fatal(err)
			}
			if err := n.AddRoute(ctx, lease); err != nil {
				t.Fatal(err)
			}
			if err := n.startRouteQuota(ctx, api, outbox, agent, "isolated-live-kernel", lease, grant); err != nil {
				t.Fatal(err)
			}
			return
		}
		records, err := outbox.RouteAllowances()
		if err != nil || len(records) != 1 {
			t.Fatalf("lost-counter fixture records: %+v %v", records, err)
		}
		if err := n.deleteQuotaObjects(nil, records[0].ID); err != nil {
			t.Fatal(err)
		}
		if err := n.finishRouteQuota(ctx, api, outbox, agent, "isolated-live-kernel", records[0]); err == nil || !strings.Contains(err.Error(), "requires reconciliation") {
			t.Fatalf("missing counter was not held for reconciliation: %v", err)
		}
		probeLiveLegacyUDP(t, ctx, "198.18.0.1", true)
		writeLiveQuotaFile(t, work, "route.held", records[0].ID.String())
	case "recover-sni":
		if err := api.FlushSNIAllowances(ctx, outbox, os.Getenv("WRAPLINK_LIVE_QUOTA_AGENT")); err != nil {
			t.Fatal(err)
		}
	default:
		t.Fatalf("unknown live node role %q", role)
	}
}

func liveFamily() nftables.TableFamily {
	if os.Getenv("WRAPLINK_LIVE_QUOTA_IPV6") == "true" {
		return nftables.TableFamilyIPv6
	}
	return nftables.TableFamilyIPv4
}

func runLiveQuotaRoute(t *testing.T, ctx context.Context, work string, api usage.Client, outbox *usage.Outbox, grant client.AccessGrant) {
	t.Helper()
	run := func(args ...string) {
		t.Helper()
		if output, err := exec.CommandContext(ctx, "ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %v: %s", args, err, output)
		}
	}
	for _, peer := range []struct{ name, edge, remote, v4, v6 string }{
		{"usage-client", "wlc-edge", "wlc-peer", "198.18.0", "fd42:18"},
		{"usage-origin", "wlo-edge", "wlo-peer", "198.19.0", "fd42:19"},
	} {
		run("netns", "add", peer.name)
		run("link", "add", peer.edge, "type", "veth", "peer", "name", peer.remote)
		run("link", "set", peer.remote, "netns", peer.name)
		if liveFamily() == nftables.TableFamilyIPv6 {
			run("addr", "add", peer.v6+"::1/64", "dev", peer.edge, "nodad")
			run("-n", peer.name, "addr", "add", peer.v6+"::2/64", "dev", peer.remote, "nodad")
		} else {
			run("addr", "add", peer.v4+".1/24", "dev", peer.edge)
			run("-n", peer.name, "addr", "add", peer.v4+".2/24", "dev", peer.remote)
		}
		run("link", "set", peer.edge, "up")
		run("-n", peer.name, "link", "set", peer.remote, "up")
		if liveFamily() == nftables.TableFamilyIPv6 {
			run("-n", peer.name, "-6", "route", "add", "default", "via", peer.v6+"::1")
		} else {
			run("-n", peer.name, "route", "add", "default", "via", peer.v4+".1")
		}
	}

	n, err := newNFT(liveFamily(), false)
	if err != nil {
		t.Fatal(err)
	}
	lease := liveQuotaLease()
	agent := os.Getenv("WRAPLINK_LIVE_QUOTA_AGENT")
	if key := os.Getenv("WRAPLINK_LIVE_QUOTA_LEGACY_KEY"); key != "" {
		verifyLiveLegacyCutover(t, ctx, work, n, lease, grant, agent, usage.Client{URL: api.URL, Key: key}, outbox)
	} else {
		if err := n.enableRouteQuota([]string{lease.Address}); err != nil {
			t.Fatal(err)
		}
		if err := n.ReplaceAllowedSources(ctx, true, []client.AccessGrant{grant}); err != nil {
			t.Fatal(err)
		}
		if err := n.AddRoute(ctx, lease); err != nil {
			t.Fatal(err)
		}
	}
	// Measure forwarded bytes independently in a later netfilter hook. These
	// counters do not participate in quota decisions or settlement.
	conn := &nftables.Conn{}
	table := conn.AddTable(&nftables.Table{Family: liveFamily(), Name: "release_measurement"})
	forward := conn.AddChain(&nftables.Chain{
		Name: "admitted", Table: table, Hooknum: nftables.ChainHookForward,
		Priority: nftables.ChainPriorityRef(*nftables.ChainPriorityFilter + 1), Type: nftables.ChainTypeFilter,
	})
	for _, interfaceKey := range []expr.MetaKey{expr.MetaKeyIIFNAME, expr.MetaKeyOIFNAME} {
		conn.AddRule(&nftables.Rule{Table: table, Chain: forward, Exprs: []expr.Any{
			&expr.Meta{Key: interfaceKey, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: append([]byte("wlo-edge"), make([]byte, 8)...)},
			&expr.Counter{},
		}})
	}
	if err := conn.Flush(); err != nil {
		t.Fatal(err)
	}

	boot := "isolated-live-kernel"
	if err := n.refreshRouteQuota(ctx, api, outbox, agent, boot, nil); err != nil {
		t.Fatal(err)
	}
	writeLiveQuotaFile(t, work, "route.ready", "")
	for {
		if _, err := os.Stat(filepath.Join(work, "stop")); err == nil {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(100 * time.Millisecond):
		}
	}
	if err := finishLiveRouteQuota(t, ctx, work, api, outbox, n, agent); err != nil {
		t.Fatal(err)
	}
}

func finishLiveRouteQuota(t *testing.T, ctx context.Context, work string, api usage.Client, outbox *usage.Outbox, n *NFT, agent string) error {
	t.Helper()
	records, err := outbox.RouteAllowances()
	if err != nil || len(records) != 1 {
		t.Fatalf("route records: %+v %v", records, err)
	}
	if err := n.finishRouteQuota(ctx, api, outbox, agent, "isolated-live-kernel", records[0]); err != nil {
		return err
	}
	rules, err := (&nftables.Conn{}).GetRules(&nftables.Table{Family: liveFamily(), Name: "release_measurement"}, &nftables.Chain{Name: "admitted"})
	if err != nil || len(rules) != 2 {
		t.Fatalf("measurement rules: %v %v", rules, err)
	}
	var total uint64
	for _, rule := range rules {
		counter, ok := rule.Exprs[2].(*expr.Counter)
		if !ok {
			t.Fatal("measurement counter missing")
		}
		total += counter.Bytes
	}
	writeLiveQuotaFile(t, work, "route.bytes", fmt.Sprint(total))
	return nil
}

func liveQuotaLease() client.Lease {
	edge, origin := "198.18.0.1", "198.19.0.2"
	if liveFamily() == nftables.TableFamilyIPv6 {
		edge, origin = "fd42:18::1", "fd42:19::2"
	}
	return client.Lease{ID: os.Getenv("WRAPLINK_LIVE_QUOTA_ALLOCATION"), Type: "route", Address: edge,
		DestinationIP: origin, Protocol: "tcp_udp", DestinationPortStart: 47891, DestinationPortEnd: 47891}
}

func writeLiveQuotaFile(t *testing.T, work, name, value string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(work, name), []byte(strings.TrimSpace(value)), 0644); err != nil {
		t.Fatal(err)
	}
}

// Exercise legacy DNAT and the durable outbox before waiting behind the
// default-drop guard for the orchestrator to switch the control plane.
func verifyLiveLegacyCutover(t *testing.T, ctx context.Context, work string, n *NFT, lease client.Lease, grant client.AccessGrant, agent string, api usage.Client, outbox *usage.Outbox) {
	t.Helper()
	n.usageEnabled = true
	if err := n.ReplaceAllowedSources(ctx, true, []client.AccessGrant{grant}); err != nil {
		t.Fatal(err)
	}
	if err := n.AddRoute(ctx, lease); err != nil {
		t.Fatal(err)
	}
	if err := n.SampleRouteUsage(ctx, outbox, agent); err != nil {
		t.Fatal(err)
	}
	origin := exec.CommandContext(ctx, "ip", "netns", "exec", "usage-origin", os.Args[0], "-test.run=^TestKernelRouteUsageTrafficPeer$")
	origin.Env = append(os.Environ(), "WRAPLINK_USAGE_TRAFFIC_PEER=origin")
	stdout, err := origin.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := origin.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = origin.Process.Kill(); _ = origin.Wait() }()
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil || strings.TrimSpace(line) != "usage origin ready" {
		t.Fatalf("legacy origin startup: %q %v", line, err)
	}
	probeLiveLegacyUDP(t, ctx, lease.Address, false)
	if err := n.SampleRouteUsage(ctx, outbox, agent); err != nil {
		t.Fatal(err)
	}
	sender := usage.Sender{Client: api, Outbox: outbox}
	if sent, err := sender.Flush(ctx); err != nil || sent != 1 {
		t.Fatalf("legacy outbox drain: sent=%d error=%v", sent, err)
	}
	pending, err := outbox.Pending()
	if err != nil || len(pending) != 0 {
		t.Fatalf("legacy outbox still pending: %+v %v", pending, err)
	}
	n.usageEnabled = false
	if err := n.enableRouteQuota([]string{lease.Address}); err != nil {
		t.Fatal(err)
	}
	probeLiveLegacyUDP(t, ctx, lease.Address, true)
	writeLiveQuotaFile(t, work, "legacy.drained", "")
	for {
		if _, err := os.Stat(filepath.Join(work, "strict")); err == nil {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func probeLiveLegacyUDP(t *testing.T, ctx context.Context, ip string, drop bool) {
	t.Helper()
	probe := exec.CommandContext(ctx, "ip", "netns", "exec", "usage-client", os.Args[0], "-test.run=^TestKernelRouteUsageTrafficPeer$")
	probe.Env = append(os.Environ(), "WRAPLINK_USAGE_TRAFFIC_PEER=client", "WRAPLINK_USAGE_TARGET="+ip)
	if drop {
		probe.Env = append(probe.Env, "WRAPLINK_USAGE_EXPECT_DROP=1")
	}
	if output, err := probe.CombinedOutput(); err != nil {
		t.Fatalf("legacy forwarding probe: %v: %s", err, output)
	}
}
