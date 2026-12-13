package main

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"flag"
	"github.com/wraplink/edge-agent/internal/protection"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/wraplink/edge-agent/internal/agent"
	"github.com/wraplink/edge-agent/internal/alertreport"
	"github.com/wraplink/edge-agent/internal/allocator"
	"github.com/wraplink/edge-agent/internal/client"
	"github.com/wraplink/edge-agent/internal/config"
	"github.com/wraplink/edge-agent/internal/dataplane"
	"github.com/wraplink/edge-agent/internal/inventory"
	"github.com/wraplink/edge-agent/internal/origindns"
	"github.com/wraplink/edge-agent/internal/sessioncontrol"
	"github.com/wraplink/edge-agent/internal/sniproxy"
	"github.com/wraplink/edge-agent/internal/usage"
)

var alerts = alertreport.FromEnv("edge-agent")

func reportAlert(code, summary string) {
	go func() { _ = alerts.Send(code, "critical", summary) }()
}

func main() {
	configFile := flag.String("config", "config.yml", "path to configuration file")
	check := flag.Bool("check-accounting", false, "validate accounting without starting the agent")
	flag.Parse()

	cfg, err := config.Load(*configFile)
	if err != nil {
		log.Fatalf("load config: %v", err)
	}

	if err := cfg.ValidateAccounting(); err != nil {
		log.Fatalf("accounting configuration: %v", err)
	}
	if cfg.Backend.UsageOutboxDir != "" {
		if _, err := usage.OpenOutbox(cfg.Backend.UsageOutboxDir); err != nil {
			log.Fatal(err)
		}
		file, err := os.CreateTemp(cfg.Backend.UsageOutboxDir, ".write-test-")
		if err != nil {
			log.Fatal(err)
		}
		if err := file.Close(); err != nil {
			log.Fatal(err)
		}
		if err := os.Remove(file.Name()); err != nil {
			log.Fatal(err)
		}
	}
	if *check {
		log.Print("accounting preflight passed")
		return
	}
	log.Printf("edge-agent starting id=%s region=%s", cfg.Agent.ID, cfg.Agent.Region)
	log.Printf("dns-control: %s", cfg.DNSControl.URL)
	log.Printf("poll interval: %s", cfg.Agent.Interval)
	log.Printf("edge addresses: %v", cfg.Edge.Addresses)
	log.Printf("capacity: sni=%d route=%d", cfg.Agent.Capacity.SNI, cfg.Agent.Capacity.Route)

	dnsClient := client.New(cfg.DNSControl.URL, cfg.DNSControl.Token)
	bindAddresses := cfg.Edge.SNI.BindAddresses()
	sniAddresses := sniListenerAddresses(cfg.Edge.SNI, cfg.Edge.Addresses)
	if cfg.Edge.SNI.Enabled && len(cfg.Edge.SNI.ListenAddresses) > 0 && len(sniAddresses) == 0 {
		log.Fatal("no advertised edge.addresses match the configured SNI listeners")
	}
	dnsClient.SetDiagnostics(client.Diagnostics{
		OriginDNSURL:         cfg.OriginDNS.PublicURL,
		AdvertisedIPs:        cfg.Edge.Addresses,
		UpstreamDNS:          cfg.Edge.UpstreamDNS,
		SNIEnabled:           cfg.Edge.SNI.Enabled,
		GamingDynamicEnabled: cfg.Edge.SNI.Enabled && cfg.Edge.SNI.GamingDynamic,
		SNIListenAddress:     strings.Join(bindAddresses, ", "),
	})
	sniAllocator := allocator.NewSNI(sniAddresses, cfg.Backend.RoutePublicIPs)
	routeAllocator := allocator.NewRoute(cfg.Edge.Addresses)

	dataplaneManager, err := dataplane.NewManager(cfg.Edge.LocalOutputDNAT)
	if err != nil {
		log.Fatalf("create dataplane manager: %v", err)
	}

	if err := dataplaneManager.EnableIPv6Routes(cfg.Backend.RoutePublicIPs); err != nil {
		log.Fatalf("initialize IPv6 route dataplane: %v", err)
	}
	strict := os.Getenv("WRAPLINK_REQUIRE_SHARED_EDGE_QUOTA") == "true"
	sniSharedQuota := os.Getenv("WRAPLINK_SNI_SHARED_QUOTA") == "true" || (strict && cfg.Edge.SNI.Enabled)
	routeSharedQuota := os.Getenv("WRAPLINK_ROUTE_SHARED_QUOTA") == "true" || (strict && cfg.Agent.Capacity.Route > 0)
	log.Printf("accounting agent=%s sni_shared=%t route_shared=%t legacy_route=%t outbox=%t", cfg.Agent.ID, sniSharedQuota, routeSharedQuota, cfg.Backend.RouteUsageEnabled, cfg.Backend.UsageOutboxDir != "")
	if routeSharedQuota {
		if os.Getenv("WRAPLINK_SHARED_ALLOCATIONS_ENABLED") != "true" || cfg.Backend.RouteUsageEnabled || cfg.Edge.LocalOutputDNAT {
			log.Fatal("route shared quota requires shared allocations with legacy route usage and local OUTPUT disabled")
		}
		if err := dataplaneManager.EnableRouteQuota(cfg.Backend.RoutePublicIPs); err != nil {
			log.Fatalf("install strict route quota guards: %v", err)
		}
	}

	sharedQuota := (cfg.Agent.Capacity.Route == 0 || routeSharedQuota) &&
		(!cfg.Edge.SNI.Enabled || sniSharedQuota)
	dnsClient.SetSharedQuota(sharedQuota)

	dataplaneManager.ConfigureRouteEgress(cfg.Edge.AutoRouteEgress, cfg.Edge.RouteEgress, cfg.Backend.RoutePublicIPs)

	service := agent.New(
		cfg.Agent.ID,
		cfg.Agent.Region,
		cfg.Agent.Interval,
		cfg.Agent.Capacity.SNI,
		cfg.Agent.Capacity.Route,
		dnsClient,
		sniAllocator,
		routeAllocator,
		dataplaneManager,
	)

	if os.Getenv("WRAPLINK_SHARED_ALLOCATIONS_ENABLED") == "true" {
		if cfg.Backend.ControlKey == "" {
			log.Fatal("shared allocations require backend health registration")
		}
		shared, err := client.NewSharedAllocations(cfg.Backend.URL, cfg.Agent.ID, os.Getenv("WRAPLINK_SESSION_AGENT_TOKEN"))
		if err != nil {
			log.Fatalf("initialize shared allocations: %v", err)
		}
		shared.SetSharedQuota(sharedQuota)
		service.SetSharedAllocations(shared)
		log.Printf("shared backend allocation lifecycle enabled")
	}

	if cfg.Backend.URL != "" && cfg.Backend.ControlKey != "" {
		service.SetBackendHealth(inventory.AgentHealthClient{
			URL: cfg.Backend.URL,
			Key: cfg.Backend.ControlKey,
			Diagnostics: inventory.AgentDiagnostics{
				AdvertisedIPs:        cfg.Edge.Addresses,
				SNIEnabled:           cfg.Edge.SNI.Enabled,
				GamingDynamicEnabled: cfg.Edge.SNI.Enabled && cfg.Edge.SNI.GamingDynamic,
			},
		})
		service.SetRouteInventory(inventory.Client{URL: cfg.Backend.URL, Key: cfg.Backend.ControlKey}, cfg.Backend.RoutePublicIPs)
	}
	service.SetUpstreamDNS(cfg.Edge.UpstreamDNS)
	service.SetOriginDNSMode(cfg.Edge.OriginDNSMode)
	log.Printf("SNI origin DNS mode: %s", cfg.Edge.OriginDNSMode)
	log.Printf("SNI upstream DNS: %v", cfg.Edge.UpstreamDNS)

	// SNI listener configuration is loaded exclusively from config.yml.
	authorizer := &sniproxy.Authorizer{}
	service.SetEntitlementObserver(authorizer)

	ctx, cancel := signal.NotifyContext(
		context.Background(),
		os.Interrupt,
		syscall.SIGTERM,
	)
	defer cancel()
	if err := protection.Start(ctx, "agent", cfg.Agent.ID, cfg.Backend.URL, cfg.Backend.ControlKey, dataplaneManager.RefreshContent); err != nil {
		log.Fatalf("content protection configuration: %v", err)
	}
	if protection.Current() != nil {
		go dataplaneManager.WatchContent(ctx)
	}
	startAccessDiagnostics(ctx, authorizer, cfg.Diagnostics)
	if cfg.OriginDNS.Enabled {
		if err := origindns.ValidateUpstreams(cfg.Edge.UpstreamDNS); err != nil {
			log.Fatalf("origin DNS: %v", err)
		}
		listener, err := net.Listen("tcp", cfg.OriginDNS.ListenAddress)
		if err != nil {
			log.Fatalf("origin DNS listener: %v", err)
		}
		handler, err := origindns.RestrictSources(origindns.Handler{Token: cfg.OriginDNS.Token, Upstreams: cfg.Edge.UpstreamDNS}, cfg.OriginDNS.AllowedIPs)
		if err != nil {
			log.Fatalf("origin DNS: %v", err)
		}
		server := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 30 * time.Second}
		if cfg.OriginDNS.TLS.Enabled {
			server.TLSConfig, err = origindns.TLSConfig(cfg.OriginDNS.TLS.CertFile, cfg.OriginDNS.TLS.KeyFile)
			if err != nil {
				log.Fatalf("origin DNS TLS: %v", err)
			}
		}
		go func() {
			<-ctx.Done()
			shutdownCtx, done := context.WithTimeout(context.Background(), 5*time.Second)
			defer done()
			_ = server.Shutdown(shutdownCtx)
		}()
		go func() {
			var err error
			if cfg.OriginDNS.TLS.Enabled {
				err = server.ServeTLS(listener, "", "")
			} else {
				err = server.Serve(listener)
			}
			if err != nil && err != http.ErrServerClosed {
				log.Printf("origin DNS listener failed: %v", err)
				cancel()
			}
		}()
		log.Printf("origin DNS API listening on %s (native TLS: %t)", listener.Addr(), cfg.OriginDNS.TLS.Enabled)
	}

	usageClient := usage.Client{URL: cfg.Backend.URL, Key: cfg.Backend.UsageKey(), AgentToken: os.Getenv("WRAPLINK_SESSION_AGENT_TOKEN")}
	var usageOutbox *usage.Outbox
	if cfg.Backend.UsageOutboxDir != "" {
		usageOutbox, err = usage.OpenOutbox(cfg.Backend.UsageOutboxDir)
		if err != nil {
			log.Fatalf("open usage outbox: %v", err)
		}
		sender := usage.Sender{Outbox: usageOutbox, Client: usageClient}
		go func() {
			ticker := time.NewTicker(10 * time.Second)
			defer ticker.Stop()
			for {
				if err := usageClient.FlushSNIAllowances(ctx, usageOutbox, cfg.Agent.ID); err != nil && ctx.Err() == nil {
					log.Printf("SNI accounting recovery: %v", err)
				}
				if _, err := sender.Flush(ctx); err != nil && ctx.Err() == nil {
					log.Printf("usage delivery failed; will retry: %v", err)
				}
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
				}
			}
		}()
	}

	if routeSharedQuota {
		if usageOutbox == nil || usageClient.AgentToken == "" || !strings.HasPrefix(cfg.Backend.URL, "https://") {
			log.Fatal("route shared quota requires the usage outbox, HTTPS and the session agent token")
		}
		boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
		if err != nil {
			log.Fatalf("read route quota boot identity: %v", err)
		}
		go func() {
			ticker := time.NewTicker(10 * time.Second)
			defer ticker.Stop()
			for {
				if err := dataplaneManager.RefreshRouteQuota(ctx, usageClient, usageOutbox, cfg.Agent.ID, strings.TrimSpace(string(boot))); err != nil && ctx.Err() == nil {
					log.Printf("Full Route allowance refresh: %v", err)
				}
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
				}
			}
		}()
	}

	if cfg.Backend.RouteUsageEnabled {
		bootID, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
		if err != nil {
			log.Fatalf("read kernel boot ID for Full Route usage: %v", err)
		}
		if err := usageOutbox.EnsureRouteUsageBoot(string(bootID)); err != nil {
			log.Fatalf("initialize Full Route usage checkpoint: %v", err)
		}
		dataplaneManager.EnableRouteUsage()
		go func() {
			ticker := time.NewTicker(10 * time.Second)
			defer ticker.Stop()
			for {
				if err := dataplaneManager.SampleRouteUsage(ctx, usageOutbox, cfg.Agent.ID); err != nil && ctx.Err() == nil {
					log.Printf("Full Route usage collection failed: %v", err)
				}
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
				}
			}
		}()
	}

	if cfg.Edge.SNI.Enabled {
		listeners := make([]net.Listener, 0, len(bindAddresses))
		for _, address := range bindAddresses {
			listener, err := net.Listen("tcp", address)
			if err != nil {
				for _, bound := range listeners {
					_ = bound.Close()
				}
				log.Fatalf("start SNI listener %s: %v", address, err)
			}
			listeners = append(listeners, listener)
			log.Printf("SNI listener started address=%s", listener.Addr())
		}
		proxy := &sniproxy.Proxy{
			BlockListTTL:       cfg.Edge.SNI.BlockListTTL,
			Access:             authorizer,
			MaxConnections:     cfg.Edge.SNI.MaxConnections,
			ClientHelloTimeout: cfg.Edge.SNI.ClientHelloTimeout,
		}
		if protection.Current() != nil {
			go proxy.WatchContent(ctx)
		}
		if sniSharedQuota {
			if usageOutbox == nil || usageClient.AgentToken == "" || !strings.HasPrefix(cfg.Backend.URL, "https://") {
				log.Fatal("SNI shared quota requires the usage outbox, HTTPS and the session agent token")
			}
			proxy.SharedForwarder = func(ctx context.Context, ip, subscription string) (func(io.Writer, []byte, bool) (int, error), func()) {
				return usageClient.NewSNIForwarder(ctx, usageOutbox, cfg.Agent.ID, ip, subscription)
			}
		}

		if cfg.Edge.SNI.GamingDynamic {
			if err := origindns.ValidateUpstreams(cfg.Edge.UpstreamDNS); err != nil {
				log.Fatalf("gaming origin DNS: %v", err)
			}
			resolver := origindns.GamingResolver{Upstreams: cfg.Edge.UpstreamDNS}
			for _, addresses := range [][]string{cfg.Edge.Addresses, cfg.Backend.RoutePublicIPs, cfg.Edge.SNI.GamingExcludedIPs} {
				for _, value := range addresses {
					address, err := netip.ParseAddr(value)
					if err != nil {
						log.Fatalf("gaming excluded IP: %v", err)
					}
					resolver.Excluded = append(resolver.Excluded, address)
				}
			}
			proxy.GamingResolve = resolver.Resolve
			proxy.GamingCandidates = resolver.ResolveCandidates
		}
		if usageOutbox != nil {
			persistUsage := func(measurement sniproxy.SessionUsage) error {
				if measurement.UploadedBytes == 0 && measurement.DownloadedBytes == 0 {
					return nil
				}
				report := usage.Report{AgentID: cfg.Agent.ID, ClientIP: measurement.ClientIP, UploadedBytes: measurement.UploadedBytes, DownloadedBytes: measurement.DownloadedBytes, StartedAt: measurement.StartedAt, EndedAt: measurement.EndedAt}
				if _, err := usageOutbox.EnqueueNext(report); err != nil {
					log.Printf("CRITICAL: persist usage report: %v", err)
					reportAlert("usage_persist_failed", "Unable to persist usage report")
					return err
				}
				return nil
			}
			// Explicit opt-in until backend entitlement-transition fencing is wired.
			// The default retains session-close accounting and avoids a silent
			// change in the production reporting protocol.
			if os.Getenv("WRAPLINK_EXPERIMENTAL_SNI_USAGE_CHECKPOINTS") == "true" {
				proxy.PersistUsage = persistUsage
				proxy.UsageInterval = 5 * time.Second
				log.Printf("WARNING: experimental periodic SNI usage checkpoints enabled")
			} else {
				proxy.OnUsage = func(measurement sniproxy.SessionUsage) {
					if err := persistUsage(measurement); err != nil {
						// Session-close persistence is the last opportunity to
						// enqueue this in-memory measurement. Never hide a loss.
						log.Printf("CRITICAL: final SNI usage was not persisted: uploaded=%d downloaded=%d err=%v",
							measurement.UploadedBytes, measurement.DownloadedBytes, err)
						reportAlert("usage_persist_failed", "Final SNI usage measurement could not be persisted")
					}
				}
			}
		}
		// Session disconnect is opt-in until backend agent identity and
		// credential provisioning are enabled. Never reuse the shared control key.
		if token := os.Getenv("WRAPLINK_SESSION_AGENT_TOKEN"); token != "" {
			if cfg.Backend.URL == "" {
				log.Fatal("WRAPLINK_SESSION_AGENT_TOKEN requires backend URL")
			}
			if cfg.Agent.ID == "" {
				log.Fatal("session control requires agent ID")
			}
			controller := &sessioncontrol.Client{
				BaseURL:    cfg.Backend.URL,
				AgentID:    cfg.Agent.ID,
				Token:      token,
				Terminator: proxy,
			}
			// Presence is reported from the proxy's active-session snapshot.
			// Never block the connection lifecycle on backend HTTP latency.
			go func() {
				ticker := time.NewTicker(10 * time.Second)
				defer ticker.Stop()
				for {
					active := proxy.ActiveSessions()
					for start := 0; start < len(active); start += 100 {
						end := start + 100
						if end > len(active) {
							end = len(active)
						}
						batch := make([]sessioncontrol.SessionReport, 0, end-start)
						for _, session := range active[start:end] {
							batch = append(batch, sessioncontrol.SessionReport{
								SessionID:      session.ID,
								ClientIP:       session.ClientIP,
								Mode:           "sni",
								Protocol:       "tcp",
								ConnectedAt:    session.ConnectedAt,
								LastActivityAt: maxSessionActivity(session.LastActivityAt, session.ConnectedAt),
								UploadBytes:    session.UploadBytes, DownloadBytes: session.DownloadBytes,
							})
						}
						if err := controller.ReportSessions(ctx, batch); err != nil && ctx.Err() == nil {
							log.Printf("SNI session report failed: %v", err)
						}
					}
					select {
					case <-ctx.Done():
						return
					case <-ticker.C:
					}
				}
			}()
			go func() {
				ticker := time.NewTicker(10 * time.Second)
				defer ticker.Stop()
				for {
					if err := controller.PollOnce(ctx); err != nil && ctx.Err() == nil {
						log.Printf("session disconnect poll failed: %v", err)
					}
					select {
					case <-ctx.Done():
						return
					case <-ticker.C:
					}
				}
			}()
		}
		service.SetSNIForwarder(proxy)
		go func() {
			if err := proxy.Serve(ctx, listeners...); err != nil {
				log.Printf("SNI listener stopped: %v", err)
				reportAlert("sni_listener_stopped", "SNI listener stopped unexpectedly")
				cancel()
			}
		}()
	}

	if err := service.Run(ctx); err != nil {
		if ctx.Err() != nil {
			log.Printf("edge-agent stopped")
			return
		}
		_ = alerts.Send("agent_stopped", "critical", "Edge agent stopped unexpectedly")
		log.Fatalf("edge-agent failed: %v", err)
	}
}

// maxSessionActivity guards against wall-clock adjustments between session
// creation and a periodic observation.
func maxSessionActivity(observedAt, connectedAt time.Time) time.Time {
	if observedAt.Before(connectedAt) {
		return connectedAt
	}
	return observedAt
}

// startAccessDiagnostics exposes an explicitly configured inspection API.
// Operators must restrict network access and supply a strong token.
func startAccessDiagnostics(ctx context.Context, authorizer *sniproxy.Authorizer, cfg config.DiagnosticsConfig) {
	if !cfg.Enabled {
		return
	}
	token := cfg.Token
	if token == "" {
		return
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/access/allowed-ips", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		provided := r.Header.Get("Authorization")
		expected := "Bearer " + token
		if subtle.ConstantTimeCompare([]byte(provided), []byte(expected)) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		enforced, version, entries := authorizer.Snapshot()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"enforced":    enforced,
			"revision":    version,
			"count":       len(entries),
			"allowed_ips": entries,
		})
	})
	listener, err := net.Listen("tcp", cfg.ListenAddress)
	if err != nil {
		log.Printf("access diagnostics listener unavailable: %v", err)
		return
	}
	server := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdownCtx)
	}()
	go func() {
		if err := server.Serve(listener); err != nil && err != http.ErrServerClosed {
			log.Printf("access diagnostics stopped: %v", err)
		}
	}()
	log.Printf("access diagnostics listening on %s", listener.Addr())
}

// Preserve wildcard listener behavior and avoid advertising the opposite
// address family when the listener is bound to an IP literal.
func sniListenerAddresses(cfg config.SNIConfig, addresses []string) []string {
	if len(cfg.ListenAddresses) > 0 {
		bound := make(map[string]bool, len(cfg.ListenAddresses))
		for _, address := range cfg.ListenAddresses {
			host, _, _ := net.SplitHostPort(address)
			bound[net.ParseIP(host).String()] = true
		}
		var supported []string
		for _, address := range addresses {
			if bound[net.ParseIP(address).String()] {
				supported = append(supported, address)
			}
		}
		return supported
	}
	host, _, _ := net.SplitHostPort(cfg.ListenAddress)
	ip := net.ParseIP(host)
	if ip == nil || (ip.To4() == nil && ip.IsUnspecified()) {
		return addresses
	}
	var supported []string
	for _, address := range addresses {
		if (net.ParseIP(address).To4() == nil) == (ip.To4() == nil) {
			supported = append(supported, address)
		}
	}
	return supported
}
