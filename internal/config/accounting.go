package config

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

// ValidateAccounting runs before network listeners, registration or kernel changes.
// Legacy reports remain supported during a drained rolling migration.
func (c Config) ValidateAccounting() error {
	for _, key := range []string{"WRAPLINK_REQUIRE_SHARED_EDGE_QUOTA", "WRAPLINK_SHARED_ALLOCATIONS_ENABLED", "WRAPLINK_ROUTE_SHARED_QUOTA", "WRAPLINK_SNI_SHARED_QUOTA", "EDGE_ROUTE_USAGE_ENABLED"} {
		if value, ok := os.LookupEnv(key); ok && value != "true" && value != "false" {
			return fmt.Errorf("%s must be true or false", key)
		}
	}
	strict := os.Getenv("WRAPLINK_REQUIRE_SHARED_EDGE_QUOTA") == "true"
	sni := c.Edge.SNI.Enabled
	route := c.Agent.Capacity.Route > 0
	sharedSNI := sni && (strict || os.Getenv("WRAPLINK_SNI_SHARED_QUOTA") == "true")
	sharedRoute := route && (strict || os.Getenv("WRAPLINK_ROUTE_SHARED_QUOTA") == "true")
	if !sni && !route {
		return nil
	}
	if !filepath.IsAbs(c.Backend.UsageOutboxDir) {
		return fmt.Errorf("metered services require a persistent absolute EDGE_USAGE_OUTBOX_DIR or WRAPLINK_REQUIRE_SHARED_EDGE_QUOTA=true")
	}
	if route && !sharedRoute && !c.Backend.RouteUsageEnabled {
		return fmt.Errorf("Full Route requires shared quota or legacy backend.route_usage_enabled")
	}
	if sharedRoute && (c.Backend.RouteUsageEnabled || c.Edge.LocalOutputDNAT || os.Getenv("WRAPLINK_SHARED_ALLOCATIONS_ENABLED") != "true") {
		return fmt.Errorf("shared route quota requires shared allocations, no legacy route usage and no local OUTPUT DNAT")
	}
	if (sni && !sharedSNI || route && !sharedRoute) && (len(c.Backend.UsageKey()) < 32 || c.Backend.UsageKey() == "CHANGE_ME") {
		return fmt.Errorf("legacy usage requires the matching Backend usage key (at least 32 characters)")
	}
	if sharedSNI || sharedRoute {
		u, err := url.Parse(c.Backend.URL)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return fmt.Errorf("shared accounting requires an HTTPS WRAPLINK_BACKEND_URL without credentials, query or fragment")
		}
		token := os.Getenv("WRAPLINK_SESSION_AGENT_TOKEN")
		if len(token) < 32 || len(token) > 512 || strings.ContainsAny(token, " \t\r\n,") || token == c.Backend.ControlKey || token == c.Backend.UsageIngestKey || token == c.DNSControl.Token {
			return fmt.Errorf("set a separately provisioned WRAPLINK_SESSION_AGENT_TOKEN (32-512 characters)")
		}
	}
	return nil
}
