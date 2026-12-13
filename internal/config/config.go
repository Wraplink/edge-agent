package config

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

type Config struct {
	DNSControl  DNSControlConfig  `yaml:"dns_control"`
	Backend     BackendConfig     `yaml:"backend"`
	Agent       AgentConfig       `yaml:"agent"`
	Edge        EdgeConfig        `yaml:"edge"`
	Diagnostics DiagnosticsConfig `yaml:"diagnostics"`
	OriginDNS   OriginDNSConfig   `yaml:"origin_dns"`
}

type OriginDNSTLSConfig struct {
	Enabled  bool   `yaml:"enabled"`
	CertFile string `yaml:"cert_file"`
	KeyFile  string `yaml:"key_file"`
}

type OriginDNSConfig struct {
	TLS           OriginDNSTLSConfig `yaml:"tls"`
	AllowedIPs    []string           `yaml:"allowed_ips"`
	PublicURL     string             `yaml:"public_url"`
	Enabled       bool               `yaml:"enabled"`
	ListenAddress string             `yaml:"listen_address"`
	Token         string             `yaml:"token"`
}

type DiagnosticsConfig struct {
	Enabled       bool   `yaml:"enabled"`
	ListenAddress string `yaml:"listen_address"`
	Token         string `yaml:"token"`
}

type BackendConfig struct {
	URL               string   `yaml:"url"`
	ControlKey        string   `yaml:"control_key"`
	RoutePublicIPs    []string `yaml:"route_public_ips"`
	UsageOutboxDir    string   `yaml:"usage_outbox_dir"`
	UsageIngestKey    string   `yaml:"usage_ingest_key"`
	RouteUsageEnabled bool     `yaml:"route_usage_enabled"`
}

type DNSControlConfig struct {
	URL   string `yaml:"url"`
	Token string `yaml:"token"`
}

type AgentConfig struct {
	ID       string         `yaml:"id"`
	Region   string         `yaml:"region"`
	Interval time.Duration  `yaml:"interval"`
	Capacity CapacityConfig `yaml:"capacity"`
}

type CapacityConfig struct {
	SNI   int `yaml:"sni"`
	Route int `yaml:"route"`
}

type EdgeConfig struct {
	Addresses       []string                     `yaml:"addresses"`
	UpstreamDNS     []string                     `yaml:"upstream_dns"`
	OriginDNSMode   string                       `yaml:"origin_dns_mode"`
	SNI             SNIConfig                    `yaml:"sni"`
	LocalOutputDNAT bool                         `yaml:"local_output_dnat"`
	AutoRouteEgress bool                         `yaml:"auto_route_egress"`
	RouteEgress     map[string]RouteEgressConfig `yaml:"route_egress"`
}

type RouteEgressConfig struct {
	Interface    string `yaml:"interface"`
	Gateway      string `yaml:"gateway"`
	Table        int    `yaml:"table"`
	RulePriority int    `yaml:"rule_priority"`
}

var routeInterfaceName = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,15}$`)

func (c Config) validateRouteEgress() error {
	if !c.Edge.AutoRouteEgress && len(c.Edge.RouteEgress) == 0 {
		return nil
	}
	inventory := make(map[string]bool, len(c.Backend.RoutePublicIPs))
	for _, address := range c.Backend.RoutePublicIPs {
		inventory[strings.TrimSpace(address)] = true
	}
	discovery := c.Edge.AutoRouteEgress || len(inventory) != len(c.Edge.RouteEgress)
	for _, egress := range c.Edge.RouteEgress {
		discovery = discovery || egress.Table == 0 || egress.RulePriority == 0
	}
	tables := make(map[int]bool)
	priorities := make(map[int]bool)
	for address, egress := range c.Edge.RouteEgress {
		if !inventory[address] {
			return fmt.Errorf("edge.route_egress address %q is not in backend.route_public_ips", address)
		}
		gateway, err := netip.ParseAddr(egress.Gateway)
		routeIP, routeErr := netip.ParseAddr(address)
		if (egress.Gateway != "" && (err != nil || gateway.Zone() != "" || routeErr != nil || gateway.Unmap().Is4() != routeIP.Unmap().Is4())) ||
			(egress.Interface != "" && !routeInterfaceName.MatchString(egress.Interface)) {
			return fmt.Errorf("invalid interface or gateway family for edge.route_egress address %s", address)
		}
		for _, id := range []int{egress.Table, egress.RulePriority} {
			if id != 0 && (id < 1000 || id > 32765 || (discovery && id >= 20000 && id <= 21999)) {
				return fmt.Errorf("edge.route_egress address %s has an invalid ID (use 1000 through 32765 and reserve 20000–21999 when discovery is enabled)", address)
			}
		}
		if (egress.Table != 0 && tables[egress.Table]) || (egress.RulePriority != 0 && priorities[egress.RulePriority]) {
			return fmt.Errorf("edge.route_egress tables and rule priorities must be unique")
		}
		tables[egress.Table] = true
		priorities[egress.RulePriority] = true
	}
	return nil
}

type SNIConfig struct {
	BlockListTTL       time.Duration `yaml:"block_list_ttl"`
	GamingDynamic      bool          `yaml:"gaming_dynamic"`
	GamingExcludedIPs  []string      `yaml:"gaming_excluded_ips"`
	Enabled            bool          `yaml:"enabled"`
	ListenAddresses    []string      `yaml:"listen_addresses"`
	ListenAddress      string        `yaml:"listen_address"`
	MaxConnections     int           `yaml:"max_connections"`
	ClientHelloTimeout time.Duration `yaml:"client_hello_timeout"`
}

// BindAddresses returns the explicit listener list when configured.
func (c SNIConfig) BindAddresses() []string {
	if len(c.ListenAddresses) > 0 {
		return c.ListenAddresses
	}
	return []string{c.ListenAddress}
}

func Load(filename string) (Config, error) {
	data, err := os.ReadFile(filename)
	if err != nil {
		return Config{}, fmt.Errorf("read config %q: %w", filename, err)
	}

	// Expand environment placeholders after debug.sh (or the container runtime)
	// supplies variables. Do not silently use literal ${VAR} strings.
	missing := make([]string, 0)
	expanded := os.Expand(string(data), func(key string) string {
		value, ok := os.LookupEnv(key)
		if !ok {
			missing = append(missing, key)
		}
		return value
	})
	if len(missing) > 0 {
		sort.Strings(missing)
		return Config{}, fmt.Errorf("expand config %q: missing environment variables: %s", filename, strings.Join(missing, ", "))
	}
	data = []byte(expanded)

	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return Config{}, fmt.Errorf("parse config %q: %w", filename, err)
	}

	if value := strings.TrimSpace(os.Getenv("EDGE_SNI_BLOCK_LIST_TTL")); value != "" {
		ttl, err := time.ParseDuration(value)
		if err != nil || ttl <= 0 {
			return Config{}, fmt.Errorf("invalid EDGE_SNI_BLOCK_LIST_TTL %q", value)
		}
		cfg.Edge.SNI.BlockListTTL = ttl
	}
	if cfg.Edge.SNI.BlockListTTL == 0 {
		cfg.Edge.SNI.BlockListTTL = 45 * time.Second
	}
	cfg.DNSControl.URL = strings.TrimRight(strings.TrimSpace(cfg.DNSControl.URL), "/")
	cfg.Backend.URL = strings.TrimRight(strings.TrimSpace(cfg.Backend.URL), "/")
	cfg.Backend.UsageOutboxDir = strings.TrimSpace(cfg.Backend.UsageOutboxDir)
	// Existing standalone YAML predates the durable usage journal.
	if cfg.Backend.UsageOutboxDir == "" {
		cfg.Backend.UsageOutboxDir = strings.TrimSpace(os.Getenv("EDGE_USAGE_OUTBOX_DIR"))
	}
	if cfg.Backend.UsageIngestKey == "" {
		cfg.Backend.UsageIngestKey = strings.TrimSpace(os.Getenv("NETWORK_USAGE_INGEST_KEY"))
	}
	if cfg.Backend.UsageOutboxDir == "" && (os.Getenv("WRAPLINK_REQUIRE_SHARED_EDGE_QUOTA") == "true" ||
		os.Getenv("WRAPLINK_SNI_SHARED_QUOTA") == "true" || os.Getenv("WRAPLINK_ROUTE_SHARED_QUOTA") == "true") {
		cfg.Backend.UsageOutboxDir = "/var/lib/edge-agent/usage"
	}
	cfg.Agent.ID = strings.TrimSpace(cfg.Agent.ID)
	cfg.Agent.Region = strings.TrimSpace(cfg.Agent.Region)
	cfg.Edge.SNI.ListenAddress = strings.TrimSpace(cfg.Edge.SNI.ListenAddress)
	for i, address := range cfg.Edge.SNI.ListenAddresses {
		cfg.Edge.SNI.ListenAddresses[i] = strings.TrimSpace(address)
	}
	cfg.Diagnostics.ListenAddress = strings.TrimSpace(cfg.Diagnostics.ListenAddress)
	if len(cfg.Edge.UpstreamDNS) == 0 {
		cfg.Edge.UpstreamDNS = []string{"1.1.1.1:53", "8.8.8.8:53"}
	}
	for i := range cfg.Edge.UpstreamDNS {
		cfg.Edge.UpstreamDNS[i] = strings.TrimSpace(cfg.Edge.UpstreamDNS[i])
	}
	for i, address := range cfg.Edge.Addresses {
		if ip := net.ParseIP(strings.TrimSpace(address)); ip != nil {
			cfg.Edge.Addresses[i] = ip.String()
		}
	}
	for i, address := range cfg.Backend.RoutePublicIPs {
		if ip := net.ParseIP(strings.TrimSpace(address)); ip != nil {
			cfg.Backend.RoutePublicIPs[i] = ip.String()
		}
	}
	if len(cfg.Edge.RouteEgress) > 0 {
		canonical := make(map[string]RouteEgressConfig, len(cfg.Edge.RouteEgress))
		for address, mapping := range cfg.Edge.RouteEgress {
			if ip := net.ParseIP(strings.TrimSpace(address)); ip != nil {
				address = ip.String()
			}
			if _, duplicate := canonical[address]; duplicate {
				return Config{}, fmt.Errorf("duplicate route egress mapping for %s", address)
			}
			if gateway := net.ParseIP(strings.TrimSpace(mapping.Gateway)); gateway != nil {
				mapping.Gateway = gateway.String()
			}
			canonical[address] = mapping
		}
		cfg.Edge.RouteEgress = canonical
	}

	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// UsageKey preserves deployments that previously used the control key for ingestion.
func (c BackendConfig) UsageKey() string {
	if key := strings.TrimSpace(c.UsageIngestKey); key != "" {
		return key
	}
	return c.ControlKey
}

func (c Config) Validate() error {
	if c.Edge.SNI.BlockListTTL < 0 {
		return fmt.Errorf("edge.sni.block_list_ttl must be positive")
	}
	if c.Edge.SNI.GamingDynamic && c.Edge.SNI.BlockListTTL > 0 && c.Edge.SNI.BlockListTTL <= c.Agent.Interval {
		return fmt.Errorf("edge.sni.block_list_ttl must exceed agent.interval")
	}
	if c.Edge.SNI.GamingDynamic && !c.Edge.SNI.Enabled {
		return fmt.Errorf("edge.sni.gaming_dynamic requires SNI enabled")
	}
	for _, address := range c.Edge.SNI.GamingExcludedIPs {
		if _, err := netip.ParseAddr(address); err != nil {
			return fmt.Errorf("invalid gaming excluded IP %q", address)
		}
	}
	if c.Backend.RouteUsageEnabled && (c.Backend.UsageOutboxDir == "" || strings.TrimSpace(c.Backend.UsageIngestKey) == "" || c.Agent.Capacity.Route <= 0) {
		return fmt.Errorf("Full Route usage requires backend.usage_outbox_dir, backend.usage_ingest_key, and positive agent route capacity")
	}
	sharedSNI := os.Getenv("WRAPLINK_REQUIRE_SHARED_EDGE_QUOTA") == "true" || os.Getenv("WRAPLINK_SNI_SHARED_QUOTA") == "true"
	if c.Backend.UsageOutboxDir != "" && (c.Backend.URL == "" || (c.Backend.UsageKey() == "" && !(sharedSNI && os.Getenv("WRAPLINK_SESSION_AGENT_TOKEN") != ""))) {
		return fmt.Errorf("backend.url and a usage ingestion key are required when usage_outbox_dir is configured")
	}
	if c.OriginDNS.PublicURL != "" {
		u, err := url.Parse(c.OriginDNS.PublicURL)
		if !c.OriginDNS.Enabled || err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
			return fmt.Errorf("origin_dns.public_url requires enabled origin DNS and an HTTPS origin")
		}
	}
	if c.OriginDNS.Enabled {
		if c.OriginDNS.TLS.Enabled && (c.OriginDNS.TLS.CertFile == "" || c.OriginDNS.TLS.KeyFile == "") {
			return fmt.Errorf("origin_dns.tls requires cert_file and key_file")
		}
		if len(c.OriginDNS.Token) < 32 {
			return fmt.Errorf("origin_dns.token must be at least 32 characters")
		}
		if _, _, err := net.SplitHostPort(c.OriginDNS.ListenAddress); err != nil {
			return fmt.Errorf("origin_dns.listen_address: %w", err)
		}
	}
	if c.Diagnostics.Enabled {
		if c.Diagnostics.Token == "" {
			return fmt.Errorf("diagnostics.token is required when enabled")
		}
		if c.Diagnostics.ListenAddress == "" {
			return fmt.Errorf("diagnostics.listen_address is required when enabled")
		}
		if _, _, err := net.SplitHostPort(c.Diagnostics.ListenAddress); err != nil {
			return fmt.Errorf("diagnostics.listen_address: %w", err)
		}
	}
	if c.Agent.Capacity.Route > 0 && (c.Backend.URL == "" || c.Backend.ControlKey == "" || len(c.Backend.RoutePublicIPs) == 0) {
		return fmt.Errorf("backend.url, backend.control_key and backend.route_public_ips are required when route capacity is enabled")
	}
	for _, address := range c.Backend.RoutePublicIPs {
		ip := net.ParseIP(strings.TrimSpace(address))
		if ip == nil {
			return fmt.Errorf("backend.route_public_ips must contain valid IP addresses: %q", address)
		}
		found := false
		for _, edgeAddress := range c.Edge.Addresses {
			if ip.Equal(net.ParseIP(edgeAddress)) {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("backend.route_public_ips address %q is not listed in edge.addresses", address)
		}
	}
	if err := c.validateRouteEgress(); err != nil {
		return err
	}
	if c.DNSControl.URL == "" {
		return fmt.Errorf("dns_control.url is required")
	}
	if strings.TrimSpace(c.DNSControl.Token) == "" {
		return fmt.Errorf("dns_control.token is required")
	}
	if c.Agent.ID == "" {
		return fmt.Errorf("agent.id is required")
	}
	if c.Agent.Interval <= 0 {
		return fmt.Errorf("agent.interval must be greater than zero")
	}
	if c.Agent.Capacity.SNI < 0 || c.Agent.Capacity.Route < 0 {
		return fmt.Errorf("agent capacity cannot be negative")
	}
	if c.Agent.Capacity.SNI == 0 && c.Agent.Capacity.Route == 0 {
		return fmt.Errorf("at least one agent capacity must be greater than zero")
	}
	if c.Edge.OriginDNSMode != "" && c.Edge.OriginDNSMode != "local" && c.Edge.OriginDNSMode != "dns_control" {
		return fmt.Errorf("edge.origin_dns_mode must be local or dns_control")
	}
	if c.Edge.SNI.MaxConnections < 0 {
		return fmt.Errorf("edge.sni.max_connections cannot be negative")
	}
	if c.Edge.SNI.ClientHelloTimeout < 0 {
		return fmt.Errorf("edge.sni.client_hello_timeout cannot be negative")
	}
	if c.Edge.SNI.Enabled && c.Edge.SNI.MaxConnections == 0 {
		return fmt.Errorf("edge.sni.max_connections must be greater than zero when enabled")
	}
	if c.Edge.SNI.Enabled && c.Edge.SNI.ClientHelloTimeout == 0 {
		return fmt.Errorf("edge.sni.client_hello_timeout must be greater than zero when enabled")
	}
	if c.Edge.SNI.Enabled {
		if len(c.Edge.SNI.ListenAddresses) == 0 {
			if _, _, err := net.SplitHostPort(c.Edge.SNI.ListenAddress); err != nil {
				return fmt.Errorf("edge.sni.listen_address: %w", err)
			}
		}
		seen := make(map[netip.AddrPort]bool)
		for _, address := range c.Edge.SNI.ListenAddresses {
			endpoint, err := netip.ParseAddrPort(address)
			if err != nil || endpoint.Addr().Unmap().IsUnspecified() || endpoint.Addr().Zone() != "" || endpoint.Port() == 0 {
				return fmt.Errorf("edge.sni.listen_addresses requires specific IP addresses and nonzero ports: %q", address)
			}
			endpoint = netip.AddrPortFrom(endpoint.Addr().Unmap(), endpoint.Port())
			if seen[endpoint] {
				return fmt.Errorf("duplicate edge.sni.listen_addresses entry: %q", address)
			}
			seen[endpoint] = true
		}
	}
	for _, upstream := range c.Edge.UpstreamDNS {
		host, port, err := net.SplitHostPort(upstream)
		if err != nil || net.ParseIP(host) == nil || port != "53" {
			return fmt.Errorf("edge.upstream_dns must contain IP:53 addresses: %q", upstream)
		}
	}
	if len(c.Edge.Addresses) == 0 {
		return fmt.Errorf("edge.addresses must contain at least one address")
	}
	for i, address := range c.Edge.Addresses {
		if net.ParseIP(address) == nil {
			return fmt.Errorf("edge.addresses[%d] must be an IP address", i)
		}
	}
	return nil
}
