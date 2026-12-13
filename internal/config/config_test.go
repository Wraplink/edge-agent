package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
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

func TestBlockListTTLConfiguration(t *testing.T) {
	t.Setenv("DNS_CONTROL_API_URL", "http://127.0.0.1:8080")
	t.Setenv("DNS_CONTROL_API_TOKEN", "example-local-token")
	base := testConfig + "  sni:\n    enabled: true\n    gaming_dynamic: true\n    listen_address: 127.0.0.1:8443\n    max_connections: 100\n    client_hello_timeout: 5s\n"
	cases := []struct {
		name string
		yaml string
		env  string
		want time.Duration
		fail bool
	}{
		{"default", "", "", 45 * time.Second, false},
		{"yaml", "    block_list_ttl: 60s\n", "", time.Minute, false},
		{"override", "    block_list_ttl: 60s\n", "90s", 90 * time.Second, false},
		{"invalid", "", "invalid", 0, true},
		{"negative", "", "-1s", 0, true},
		{"zero", "", "0s", 0, true},
		{"heartbeat boundary", "", "10s", 0, true},
		{"shorter than heartbeat", "", "5s", 0, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("EDGE_SNI_BLOCK_LIST_TTL", tc.env)
			cfg, err := Load(writeTestConfig(t, base+tc.yaml))
			if tc.fail {
				if err == nil {
					t.Fatal("expected invalid TTL to be rejected")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if cfg.Edge.SNI.BlockListTTL != tc.want {
				t.Fatalf("TTL = %s, want %s", cfg.Edge.SNI.BlockListTTL, tc.want)
			}
		})
	}
}

func TestStandaloneAccountingWithExistingYAML(t *testing.T) {
	t.Setenv("DNS_CONTROL_API_URL", "https://dns.example")
	t.Setenv("DNS_CONTROL_API_TOKEN", "test")
	t.Setenv("WRAPLINK_REQUIRE_SHARED_EDGE_QUOTA", "true")
	t.Setenv("EDGE_USAGE_OUTBOX_DIR", "")
	path := writeTestConfig(t, testConfig+"backend:\n  url: https://api.example\n  control_key: test\n")
	for env, want := range map[string]string{"": "/var/lib/edge-agent/usage", "/custom": "/custom"} {
		t.Setenv("EDGE_USAGE_OUTBOX_DIR", env)
		cfg, err := Load(path)
		if err != nil {
			t.Fatal(err)
		}
		if cfg.Backend.UsageOutboxDir != want {
			t.Fatal(cfg.Backend.UsageOutboxDir)
		}
	}
}

func TestAccountingPreflight(t *testing.T) {
	var c Config
	c.Edge.SNI.Enabled = true
	c.Backend.URL = "https://backend.test"
	t.Setenv("WRAPLINK_REQUIRE_SHARED_EDGE_QUOTA", "false")
	if c.ValidateAccounting() == nil {
		t.Fatal("unmetered SNI")
	}
	c.Backend.UsageOutboxDir = t.TempDir()
	c.Backend.UsageIngestKey = strings.Repeat("a", 32)
	if err := c.ValidateAccounting(); err != nil {
		t.Fatal(err)
	}
	t.Setenv("WRAPLINK_REQUIRE_SHARED_EDGE_QUOTA", "true")
	t.Setenv("WRAPLINK_SESSION_AGENT_TOKEN", c.Backend.UsageIngestKey)
	if c.ValidateAccounting() == nil {
		t.Fatal("shared key reused")
	}
	t.Setenv("WRAPLINK_SESSION_AGENT_TOKEN", strings.Repeat("b", 32))
	if err := c.ValidateAccounting(); err != nil {
		t.Fatal(err)
	}
	c.Agent.Capacity.Route = 1
	t.Setenv("WRAPLINK_SHARED_ALLOCATIONS_ENABLED", "false")
	if c.ValidateAccounting() == nil {
		t.Fatal("legacy allocation accepted")
	}
	t.Setenv("WRAPLINK_SHARED_ALLOCATIONS_ENABLED", "true")
	if err := c.ValidateAccounting(); err != nil {
		t.Fatal(err)
	}
	t.Setenv("WRAPLINK_SNI_SHARED_QUOTA", "treu")
	if c.ValidateAccounting() == nil {
		t.Fatal("invalid flag")
	}
}
