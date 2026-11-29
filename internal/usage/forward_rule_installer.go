package usage

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os/exec"
	"sort"
	"strings"

	"github.com/wraplink/edge-agent/internal/client"
)

// ForwardRuleInstaller owns only the dedicated route_accounting chain.
// It requires the WrapLink IPv4 table to exist and must be invoked only
// after entitlement and route leases have been reconciled. This is not yet
// wired into the agent lifecycle.
type ForwardRuleInstaller struct {
	Command string
	Table   string
	Chain   string
}

// RenderForwardRules produces an nft -f batch. Conntrack's original
// destination matches the allocated route IP even after DNAT, so unrelated
// direct traffic to the same origin is excluded. Download rules also match
// the original source client to avoid attributing other forwarded flows.
func RenderForwardRules(leases []client.Lease, clientIPs []string, table, chain string) (string, error) {
	if table == "" {
		table = "wraplink"
	}
	if chain == "" {
		chain = "route_accounting"
	}
	if !safeNFTIdentifier(table) || !safeNFTIdentifier(chain) {
		return "", fmt.Errorf("invalid nftables identifier")
	}
	clients := map[string]bool{}
	for _, s := range clientIPs {
		ip := net.ParseIP(s)
		if ip == nil || ip.To4() == nil {
			return "", fmt.Errorf("invalid client IPv4 %q", s)
		}
		clients[ip.To4().String()] = true
	}
	type route struct{ public, origin, proto string }
	type ports struct{ start, end uint16 }
	ranges := map[route][]ports{}
	for _, lease := range leases {
		if lease.Type != "route" {
			continue
		}
		public := net.ParseIP(lease.Address)
		origin := net.ParseIP(lease.DestinationIP)
		if public == nil || public.To4() == nil || origin == nil || origin.To4() == nil {
			return "", fmt.Errorf("invalid route address in lease %q", lease.ID)
		}
		protocols := []string{lease.Protocol}
		if lease.Protocol == "tcp_udp" {
			protocols = []string{"tcp", "udp"}
		}
		start, end := lease.DestinationPortStart, lease.DestinationPortEnd
		if start == 0 && end == 0 {
			end = 65535
		} else if start == 0 || end < start {
			return "", fmt.Errorf("invalid route port range in lease %q", lease.ID)
		}
		for _, proto := range protocols {
			if proto != "tcp" && proto != "udp" {
				return "", fmt.Errorf("invalid route protocol %q", proto)
			}
			key := route{public.To4().String(), origin.To4().String(), proto}
			ranges[key] = append(ranges[key], ports{start, end})
		}
	}
	var routes []route
	for r := range ranges {
		routes = append(routes, r)
	}
	sort.Slice(routes, func(i, j int) bool {
		a, b := routes[i], routes[j]
		return a.public+a.origin+a.proto < b.public+b.origin+b.proto
	})
	var addresses []string
	for ip := range clients {
		addresses = append(addresses, ip)
	}
	sort.Strings(addresses)
	var script strings.Builder
	// Merge overlapping port ranges so a forwarded packet can only match
	// one rule per client, tuple, and direction.
	for _, r := range routes {
		original := ranges[r]
		sort.Slice(original, func(i, j int) bool { return original[i].start < original[j].start })
		merged := original[:0]
		for _, span := range original {
			if last := len(merged) - 1; last >= 0 && uint32(span.start) <= uint32(merged[last].end)+1 {
				merged[last].end = max(merged[last].end, span.end)
			} else {
				merged = append(merged, span)
			}
		}
		for _, span := range merged {
			portMatch := ""
			if span.start != 0 || span.end != 65535 {
				portMatch = fmt.Sprintf(" ct original proto-dst %d", span.start)
				if span.end != span.start {
					portMatch += fmt.Sprintf("-%d", span.end)
				}
			}
			id := strings.ReplaceAll(fmt.Sprintf("%s-%s-%s-%d-%d", r.public, r.origin, r.proto, span.start, span.end), ".", "_")
			for _, ip := range addresses {
				fmt.Fprintf(&script, "add rule ip %s %s ip saddr %s ip daddr %s ct direction original ct status dnat ct original daddr %s meta l4proto %s%s counter comment %q\n", table, chain, ip, r.origin, r.public, r.proto, portMatch, "wraplink:route-usage:"+ip+":upload:"+id)
				fmt.Fprintf(&script, "add rule ip %s %s ip saddr %s ip daddr %s ct direction reply ct status dnat ct original saddr %s ct original daddr %s meta l4proto %s%s counter comment %q\n", table, chain, r.origin, ip, ip, r.public, r.proto, portMatch, "wraplink:route-usage:"+ip+":download:"+id)
			}
		}
	}
	return script.String(), nil
}

func safeNFTIdentifier(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c != '_' && c != '-' && (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') {
			return false
		}
	}
	return true
}

// ExistingAccountingRules reports whether a chain already contains rules.
// Replacing an active counter chain would discard unreported bytes, so Apply
// fails closed until a checkpoint-aware reconciliation mechanism is available.
func ExistingAccountingRules(data []byte) (bool, error) {
	var document struct {
		NFTables []struct {
			Rule json.RawMessage `json:"rule"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(data, &document); err != nil {
		return false, fmt.Errorf("decode accounting chain: %w", err)
	}
	if document.NFTables == nil {
		return false, fmt.Errorf("invalid accounting chain response: missing nftables array")
	}
	for _, item := range document.NFTables {
		if len(item.Rule) > 0 && string(item.Rule) != "null" {
			return true, nil
		}
	}
	return false, nil
}

func (i ForwardRuleInstaller) Apply(ctx context.Context, leases []client.Lease, clientIPs []string) error {
	table, chain := i.Table, i.Chain
	if table == "" {
		table = "wraplink"
	}
	if chain == "" {
		chain = "route_accounting"
	}
	script, err := RenderForwardRules(leases, clientIPs, table, chain)
	if err != nil {
		return err
	}
	command := i.Command
	if command == "" {
		command = "nft"
	}
	existing, err := exec.CommandContext(ctx, command, "-j", "list", "chain", "ip", table, chain).Output()
	if err != nil {
		return fmt.Errorf("inspect existing route accounting chain: %w", err)
	}
	occupied, err := ExistingAccountingRules(existing)
	if err != nil {
		return err
	}
	if occupied {
		return fmt.Errorf("refusing to replace active route accounting counters: checkpoint-aware reconciliation required")
	}
	cmd := exec.CommandContext(ctx, command, "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("install route counters: %w: %s", err, bytes.TrimSpace(output))
	}
	return nil
}
