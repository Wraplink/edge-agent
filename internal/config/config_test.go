package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testConfig = `dns_control:
  url: ${DNS_CONTROL_API_URL}
  token: ${DNS_CONTROL_API_TOKEN}
agent:
  id: edge-agent-test
  region: eu-1
  interval: 10s
  capacity:
    sni: 1
    route: 0
edge:
  addresses:
    - 203.0.113.10
`

func writeTestConfig(t *testing.T, data string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yml")
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadExpandsEnvironment(t *testing.T) {
	t.Setenv("DNS_CONTROL_API_URL", "http://127.0.0.1:8080")
	t.Setenv("DNS_CONTROL_API_TOKEN", "example-local-token")

	cfg, err := Load(writeTestConfig(t, testConfig))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.DNSControl.URL != "http://127.0.0.1:8080" {
		t.Fatalf("URL not expanded: %q", cfg.DNSControl.URL)
	}
	if cfg.DNSControl.Token != "example-local-token" {
		t.Fatal("DNS control token was not expanded")
	}
}

func TestLoadReportsMissingVariable(t *testing.T) {
	t.Setenv("DNS_CONTROL_API_URL", "http://127.0.0.1:8080")
	t.Setenv("DNS_CONTROL_API_TOKEN", "example-local-token")
	configText := strings.ReplaceAll(testConfig, "${DNS_CONTROL_API_TOKEN}", "${EDGE_AGENT_TEST_MISSING_VARIABLE}")
	_ = os.Unsetenv("EDGE_AGENT_TEST_MISSING_VARIABLE")

	_, err := Load(writeTestConfig(t, configText))
	if err == nil || !strings.Contains(err.Error(), "EDGE_AGENT_TEST_MISSING_VARIABLE") {
		t.Fatalf("expected missing environment variable error, got %v", err)
	}
}

func TestLoadRejectsEmptyControlToken(t *testing.T) {
	t.Setenv("DNS_CONTROL_API_URL", "http://127.0.0.1:8080")
	t.Setenv("DNS_CONTROL_API_TOKEN", "")

	_, err := Load(writeTestConfig(t, testConfig))
	if err == nil || !strings.Contains(err.Error(), "dns_control.token is required") {
		t.Fatalf("expected missing token error, got %v", err)
	}
}

func TestSNIListenerConfiguration(t *testing.T) {
	t.Setenv("DNS_CONTROL_API_URL", "http://127.0.0.1:8080")
	t.Setenv("DNS_CONTROL_API_TOKEN", "example-local-token")
	enabled := testConfig + "  sni:\n    enabled: true\n    listen_address: 127.0.0.1:8443\n    max_connections: 1024\n    client_hello_timeout: 5s\n"
	cfg, err := Load(writeTestConfig(t, enabled))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Edge.SNI.Enabled || cfg.Edge.SNI.ListenAddress != "127.0.0.1:8443" {
		t.Fatalf("unexpected SNI config: %+v", cfg.Edge.SNI)
	}
	missingAddress := testConfig + "  sni:\n    enabled: true\n"
	if _, err := Load(writeTestConfig(t, missingAddress)); err == nil {
		t.Fatal("enabled SNI listener must require listen_address")
	}
}

func TestExplicitSNIListenerConfiguration(t *testing.T) {
	t.Setenv("DNS_CONTROL_API_URL", "http://127.0.0.1:8080")
	t.Setenv("DNS_CONTROL_API_TOKEN", "example-local-token")
	enabled := testConfig + "  sni:\n    enabled: true\n    listen_address: ':443'\n    listen_addresses: ['192.0.2.1:443', '[2001:db8::1]:443']\n    max_connections: 1024\n    client_hello_timeout: 5s\n"
	cfg, err := Load(writeTestConfig(t, enabled))
	if err != nil {
		t.Fatal(err)
	}
	addresses := cfg.Edge.SNI.BindAddresses()
	if len(addresses) != 2 || addresses[0] != "192.0.2.1:443" || addresses[1] != "[2001:db8::1]:443" {
		t.Fatalf("unexpected bind addresses: %v", addresses)
	}
	for _, invalid := range []string{"[::]:443", "[::ffff:192.0.2.1]:443"} {
		config := strings.Replace(enabled, "[2001:db8::1]:443", invalid, 1)
		if _, err := Load(writeTestConfig(t, config)); err == nil {
			t.Fatalf("expected rejection of %q", invalid)
		}
	}
}

func TestSNIEnabledRequiresPositiveLimits(t *testing.T) {
	t.Setenv("DNS_CONTROL_API_URL", "http://127.0.0.1:8080")
	t.Setenv("DNS_CONTROL_API_TOKEN", "example-local-token")
	base := testConfig + "  sni:\n    enabled: true\n    listen_address: 127.0.0.1:8443\n"
	cases := []struct {
		name  string
		extra string
		want  string
	}{
		{"missing connections", "    client_hello_timeout: 5s\n", "edge.sni.max_connections"},
		{"negative connections", "    max_connections: -1\n    client_hello_timeout: 5s\n", "edge.sni.max_connections"},
		{"missing timeout", "    max_connections: 100\n", "edge.sni.client_hello_timeout"},
		{"negative timeout", "    max_connections: 100\n    client_hello_timeout: -1s\n", "edge.sni.client_hello_timeout"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Load(writeTestConfig(t, base+tc.extra))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected %s validation error, got %v", tc.want, err)
			}
		})
	}
}

func TestValidateRouteEgressAllowsPartialOverrides(t *testing.T) {
	cfg := Config{
		Backend: BackendConfig{RoutePublicIPs: []string{"192.0.2.2", "192.0.2.3"}},
		Edge: EdgeConfig{RouteEgress: map[string]RouteEgressConfig{
			"192.0.2.2": {Interface: "eth2", Gateway: "192.0.2.1", Table: 10102, RulePriority: 11002},
		}},
	}
	if err := cfg.validateRouteEgress(); err != nil {
		t.Fatal(err)
	}
	cfg.Edge.RouteEgress["192.0.2.3"] = RouteEgressConfig{
		Interface: "eth3", Gateway: "192.0.2.1", Table: 10103, RulePriority: 11003,
	}
	if err := cfg.validateRouteEgress(); err != nil {
		t.Fatal(err)
	}
	cfg.Edge.RouteEgress["192.0.2.3"] = cfg.Edge.RouteEgress["192.0.2.2"]
	if err := cfg.validateRouteEgress(); err == nil {
		t.Fatal("expected an error for overlapping routing table and priority")
	}
}
