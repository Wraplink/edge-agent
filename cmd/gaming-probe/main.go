package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/netip"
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
	return code
}
