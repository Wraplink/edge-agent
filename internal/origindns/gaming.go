package origindns

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
)

// GamingResolver resolves through independent upstreams and returns a pinned
// IP literal, never a hostname that could be resolved again during dialing.
type GamingResolver struct {
	Upstreams []string
	Excluded  []netip.Addr
}

func (r GamingResolver) Resolve(ctx context.Context, name string) (string, error) {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	if !validGamingName(name) {
		return "", fmt.Errorf("invalid gaming hostname")
	}
	if err := ValidateUpstreams(r.Upstreams); err != nil {
		return "", err
	}
	for _, server := range r.Upstreams {
		resolver := &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "tcp", server)
			},
		}
		addresses, err := resolver.LookupNetIP(ctx, "ip", name+".")
		if err != nil {
			continue
		}
		for _, address := range addresses {
			if r.allowed(address) {
				return net.JoinHostPort(address.Unmap().String(), "443"), nil
			}
		}
	}
	return "", fmt.Errorf("no permitted gaming origin")
}

func validGamingName(name string) bool {
	if len(name) > 253 || !strings.Contains(name, ".") || net.ParseIP(name) != nil {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

var blockedGamingNetworks = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"),
}

func (r GamingResolver) allowed(address netip.Addr) bool {
	address = address.Unmap()
	if !address.IsGlobalUnicast() || address.IsPrivate() || address.Zone() != "" {
		return false
	}
	for _, prefix := range blockedGamingNetworks {
		if prefix.Contains(address) {
			return false
		}
	}
	for _, excluded := range r.Excluded {
		if address == excluded.Unmap() {
			return false
		}
	}
	return true
}
