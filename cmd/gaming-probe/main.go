package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/wraplink/edge-agent/internal/gamingprobe"
)

func main() {
	os.Exit(run())
}

func run() int {
	kind := flag.String("kind", "", "gaming_dns, developer_dns, origin_dns or sni")
	domain := flag.String("domain", "", "controlled probe hostname")
	resolver := flag.String("resolver", "", "DNS resolver IP:53")
	addresses := flag.String("expected-ips", "", "comma-separated expected DNS addresses")
	edge := flag.String("edge", "", "SNI edge IP")
	body := flag.String("expected-body", "", "expected HTTPS response")
	origin := flag.String("origin", "", "native HTTPS origin resolver URL")
	timeout := flag.Duration("timeout", 8*time.Second, "probe timeout")
	backend := flag.String("backend", "", "HTTPS backend base URL")
	agent := flag.String("agent", "", "registered edge agent ID")
	target := flag.String("target-ip", "", "origin resolver IP for reporting")
	flag.Parse()
	if *domain == "" || *timeout <= 0 || *timeout > 30*time.Second {
		fmt.Fprintln(os.Stderr, "invalid domain or timeout")
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var check func() error
	switch *kind {
	case "gaming_dns", "developer_dns":
		var expected []netip.Addr
		for _, raw := range strings.Split(*addresses, ",") {
			ip, err := netip.ParseAddr(strings.TrimSpace(raw))
			if err != nil {
				fmt.Fprintln(os.Stderr, "invalid expected IP")
				return 2
			}
			expected = append(expected, ip)
		}
		check = func() error { return gamingprobe.DNS(ctx, *resolver, *domain, expected, *timeout) }
	case "origin_dns":
		ip, err := netip.ParseAddr(strings.TrimSpace(*addresses))
		token := os.Getenv("DNS_ORIGIN_AGENT_TOKEN")
		if err != nil || len(token) < 32 || *origin == "" {
			fmt.Fprintln(os.Stderr, "invalid origin URL, token or expected IP")
			return 2
		}
		check = func() error { return gamingprobe.OriginDNS(ctx, *origin, token, *domain, ip, *timeout) }
	case "sni":
		ip, err := netip.ParseAddr(*edge)
		if err != nil || *body == "" {
			fmt.Fprintln(os.Stderr, "invalid edge IP or expected body")
			return 2
		}
		check = func() error { return gamingprobe.SNI(ctx, ip, *domain, *body, *timeout) }
	default:
		fmt.Fprintln(os.Stderr, "kind must be gaming_dns, developer_dns, origin_dns or sni")
		return 2
	}
	if *backend != "" {
		u, err := url.Parse(*backend)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.TrimSpace(os.Getenv("WRAPLINK_FORWARDING_MONITOR_KEY")) == "" {
			fmt.Fprintln(os.Stderr, "invalid reporting configuration")
			return 2
		}
		switch *kind {
		case "gaming_dns", "developer_dns":
			*target, _, _ = net.SplitHostPort(*resolver)
			if *agent != "" {
				return 2
			}
		case "sni":
			*target = *edge
		}
		ip, err := netip.ParseAddr(*target)
		if err != nil || ip.Zone() != "" || ((*kind == "sni" || *kind == "origin_dns") && *agent == "") {
			return 2
		}
		*target = ip.Unmap().String()
	}
	start := time.Now()
	err := check()
	result := map[string]any{
		"kind": *kind, "domain": *domain, "checkedAt": time.Now().UTC(),
		"success": err == nil, "latencyMs": nil,
	}
	code := 0
	if err != nil {
		result["failureReason"] = err.Error()
		code = 1
	} else {
		result["latencyMs"] = float64(time.Since(start)) / float64(time.Millisecond)
	}
	if err := json.NewEncoder(os.Stdout).Encode(result); err != nil {
		return 2
	}
	if *backend != "" {
		result["targetIp"] = *target
		result["agentId"] = *agent
		if err := report(ctx, *backend, result); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
	}
	return code
}
