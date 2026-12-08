package gamingprobe

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"
)

// DNS checks that the configured resolver returns exactly the expected address set.
func DNS(ctx context.Context, resolver, domain string, expected []netip.Addr, timeout time.Duration) error {
	if len(expected) == 0 || timeout <= 0 || domain == "" {
		return fmt.Errorf("invalid DNS probe configuration")
	}
	host, port, err := net.SplitHostPort(resolver)
	if err != nil || net.ParseIP(host) == nil || port != "53" {
		return fmt.Errorf("resolver must be an IP with a port")
	}
	return checkDNS(ctx, resolver, domain, expected, timeout)
}

func checkDNS(ctx context.Context, resolver, domain string, expected []netip.Addr, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, resolver)
	}}
	got, err := r.LookupNetIP(ctx, "ip", strings.TrimSuffix(domain, ".")+".")
	if err != nil {
		return err
	}
	want := make(map[netip.Addr]bool)
	for _, ip := range expected {
		if !ip.IsValid() {
			return fmt.Errorf("invalid expected address")
		}
		want[ip.Unmap()] = true
	}
	seen := make(map[netip.Addr]bool)
	for _, ip := range got {
		if seen[ip.Unmap()] {
			continue
		}
		seen[ip.Unmap()] = true
		if !want[ip.Unmap()] {
			return fmt.Errorf("unexpected DNS address")
		}
		delete(want, ip.Unmap())
	}
	if len(want) != 0 {
		return fmt.Errorf("missing expected DNS address")
	}
	return nil
}

// SNI checks HTTPS through a pinned edge address, retaining normal TLS verification.
func SNI(ctx context.Context, edge netip.Addr, domain, expectedBody string, timeout time.Duration) error {
	if !edge.IsValid() || domain == "" || strings.ContainsAny(domain, "/:@?#") || expectedBody == "" || len(expectedBody) > 4096 || timeout <= 0 {
		return fmt.Errorf("invalid SNI probe configuration")
	}
	return checkHTTPS(ctx, net.JoinHostPort(edge.String(), "443"), domain, expectedBody, timeout, nil)
}

func checkHTTPS(ctx context.Context, address, domain, expectedBody string, timeout time.Duration, tlsConfig *tls.Config) error {
	tr := &http.Transport{TLSClientConfig: tlsConfig, DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, address)
	}}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+domain+"/", nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected HTTPS status: %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4097))
	if err != nil {
		return err
	}
	if string(body) != expectedBody {
		return fmt.Errorf("unexpected origin response")
	}
	return nil
}
