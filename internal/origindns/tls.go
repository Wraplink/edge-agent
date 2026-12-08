package origindns

import (
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/netip"
)

// TLSConfig validates the initial certificate and reloads the pair on each
// handshake, allowing atomic certificate renewal without restarting the agent.
func TLSConfig(certFile, keyFile string) (*tls.Config, error) {
	if _, err := tls.LoadX509KeyPair(certFile, keyFile); err != nil {
		return nil, err
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			cert, err := tls.LoadX509KeyPair(certFile, keyFile)
			return &cert, err
		},
	}, nil
}

// RestrictSources checks the actual TCP peer, never forwarded HTTP headers.
// An empty list preserves legacy behavior.
func RestrictSources(next http.Handler, values []string) (http.Handler, error) {
	var prefixes []netip.Prefix
	for _, value := range values {
		p, err := netip.ParsePrefix(value)
		if err != nil {
			a, parseErr := netip.ParseAddr(value)
			if parseErr != nil || a.Zone() != "" {
				return nil, fmt.Errorf("invalid origin DNS allowed IP or CIDR: %q", value)
			}
			a = a.Unmap()
			p = netip.PrefixFrom(a, a.BitLen())
		}
		prefixes = append(prefixes, p.Masked())
	}
	if len(prefixes) == 0 {
		return next, nil
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		a, parseErr := netip.ParseAddr(host)
		if err == nil && parseErr == nil {
			for _, p := range prefixes {
				if p.Contains(a.Unmap()) {
					next.ServeHTTP(w, r)
					return
				}
			}
		}
		http.Error(w, "forbidden", http.StatusForbidden)
	}), nil
}
