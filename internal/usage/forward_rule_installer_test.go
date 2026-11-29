package usage

import (
	"github.com/wraplink/edge-agent/internal/client"
	"strings"
	"testing"
)

func TestRenderForwardRulesConntrackScope(t *testing.T) {
	leases := []client.Lease{{ID: "r1", Type: "route", Address: "203.0.113.7", DestinationIP: "198.51.100.5", Protocol: "tcp_udp"}}
	script, err := RenderForwardRules(leases, []string{"192.0.2.10"}, "wraplink", "route_accounting")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(script, "flush chain") || strings.Contains(script, "delete chain") {
		t.Fatalf("rendered script must not destroy existing counters: %s", script)
	}
	if strings.Count(script, " counter comment ") != 4 {
		t.Fatalf("expected four counters: %s", script)
	}
	for _, part := range []string{"ct original daddr 203.0.113.7", "ct direction original", "ct direction reply", "ct original saddr 192.0.2.10", "ip daddr 198.51.100.5", "ip saddr 198.51.100.5", "meta l4proto tcp", "meta l4proto udp"} {
		if !strings.Contains(script, part) {
			t.Fatalf("missing %q in %s", part, script)
		}
	}
}

func TestRenderForwardRulesRejectsUnsafeIdentifiers(t *testing.T) {
	if _, err := RenderForwardRules(nil, nil, "wraplink;delete table", "chain"); err == nil {
		t.Fatal("accepted command injection")
	}
	if _, err := RenderForwardRules([]client.Lease{{Type: "route", Address: "bad", DestinationIP: "198.51.100.5", Protocol: "tcp"}}, nil, "", ""); err == nil {
		t.Fatal("accepted invalid route IP")
	}
}

func TestExistingAccountingRules(t *testing.T) {
	empty := []byte(`{"nftables":[{"metainfo":{"version":"1.0"}},{"chain":{"name":"route_accounting"}}]}`)
	occupied := []byte(`{"nftables":[{"chain":{"name":"route_accounting"}},{"rule":{"handle":5,"expr":[{"counter":{"bytes":500}}]}}]}`)
	yes, err := ExistingAccountingRules(empty)
	if err != nil || yes {
		t.Fatalf("empty chain: %v %v", yes, err)
	}
	yes, err = ExistingAccountingRules(occupied)
	if err != nil || !yes {
		t.Fatalf("occupied chain: %v %v", yes, err)
	}
	if _, err = ExistingAccountingRules([]byte(`{}`)); err == nil {
		t.Fatal("missing nftables array accepted")
	}
	if _, err = ExistingAccountingRules([]byte("broken")); err == nil {
		t.Fatal("invalid JSON accepted")
	}
}

func TestRenderForwardRulesMergesOverlappingDestinationPorts(t *testing.T) {
	lease := client.Lease{Type: "route", Address: "203.0.113.7", DestinationIP: "198.51.100.5", Protocol: "tcp", DestinationPortStart: 80, DestinationPortEnd: 90}
	overlap := lease
	overlap.DestinationPortStart = 85
	overlap.DestinationPortEnd = 95
	script, err := RenderForwardRules([]client.Lease{lease, overlap}, []string{"192.0.2.10"}, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(script, "ct original proto-dst 80-95") != 2 || strings.Count(script, "ct status dnat") != 2 || strings.Count(script, " counter comment ") != 2 {
		t.Fatalf("expected one DNAT counter per direction for ports 80–95: %s", script)
	}
}
