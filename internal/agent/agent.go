package agent

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/wraplink/edge-agent/internal/allocator"
	"github.com/wraplink/edge-agent/internal/client"
	"github.com/wraplink/edge-agent/internal/inventory"
)

const (
	TypeSNI   = "sni"
	TypeRoute = "route"
)

type Dataplane interface {
	Apply(context.Context, client.Lease) error
	Remove(context.Context, string) error
	ReplaceAccessGrants(context.Context, bool, []client.AccessGrant) error
}

type SNIForwarder interface {
	Register(domain, destination string) error
	Remove(domain string)
}

type EntitlementObserver interface {
	Replace(bool, []client.AccessGrant) error
}

type Agent struct {
	id       string
	region   string
	interval time.Duration

	upstreamDNS   []string
	originDNSMode string
	sniCapacity   int
	routeCapacity int

	dnsClient               *client.Client
	sharedAllocations       *client.SharedAllocations
	routeInventory          *inventory.Client
	routeInventoryWithdrawn bool
	adminDisabled           bool
	adminVersion            string
	backendHealth           *inventory.AgentHealthClient
	routePublicIPs          []string

	sniAllocator        allocator.SNIAllocator
	routeAllocator      allocator.RouteAllocator
	dataplane           Dataplane
	entitlementObserver EntitlementObserver
	sniForwarder        SNIForwarder

	mu sync.RWMutex

	active map[string]client.Lease

	entitlementConfigured bool
	entitlementEnforced   bool
	entitlementRevision   uint64
	entitlements          map[string]client.AccessGrant
}

func New(
	id string,
	region string,
	interval time.Duration,
	sniCapacity int,
	routeCapacity int,
	dnsClient *client.Client,
	sniAllocator allocator.SNIAllocator,
	routeAllocator allocator.RouteAllocator,
	dataplaneManager Dataplane,
) *Agent {
	return &Agent{
		id:             id,
		region:         region,
		interval:       interval,
		sniCapacity:    sniCapacity,
		routeCapacity:  routeCapacity,
		dnsClient:      dnsClient,
		sniAllocator:   sniAllocator,
		routeAllocator: routeAllocator,
		dataplane:      dataplaneManager,
		active:         make(map[string]client.Lease),
		entitlements:   make(map[string]client.AccessGrant),
	}
}

func (a *Agent) SetSharedAllocations(c *client.SharedAllocations) { a.sharedAllocations = c }

func (a *Agent) pollAllocations(ctx context.Context, sni, route int) (client.PollResponse, error) {
	if a.sharedAllocations != nil {
		return a.sharedAllocations.Poll(ctx, sni, route)
	}
	return a.dnsClient.Poll(ctx, a.id, sni, route)
}

func (a *Agent) reportAllocation(ctx context.Context, report client.ReportRequest) error {
	if a.sharedAllocations != nil {
		return a.sharedAllocations.Report(ctx, report)
	}
	return a.dnsClient.Report(ctx, report)
}

func (a *Agent) SetBackendHealth(c inventory.AgentHealthClient) { a.backendHealth = &c }

func (a *Agent) SetRouteInventory(c inventory.Client, addresses []string) {
	a.routeInventory = &c
	a.routePublicIPs = append([]string(nil), addresses...)
}

func (a *Agent) syncRouteInventory(ctx context.Context) {
	if a.routeInventory == nil || a.routeInventoryWithdrawn {
		return
	}
	addresses := a.routePublicIPs
	if a.routeCapacity == 0 {
		addresses = nil
	}
	if err := a.routeInventory.Register(ctx, a.id, addresses); err != nil {
		log.Printf("agent: backend route inventory registration failed: %v", err)
	} else {
		a.routeInventoryWithdrawn = a.routeCapacity == 0
		log.Printf("agent: backend route inventory registered agent=%s addresses=%d", a.id, len(addresses))
	}
}

func (a *Agent) SetOriginDNSMode(mode string) { a.originDNSMode = mode }

func (a *Agent) SetUpstreamDNS(servers []string) {
	a.upstreamDNS = append([]string(nil), servers...)
}

func (a *Agent) SetSNIForwarder(forwarder SNIForwarder) {
	a.sniForwarder = forwarder
}

func (a *Agent) SetEntitlementObserver(observer EntitlementObserver) {
	a.entitlementObserver = observer
}

func (a *Agent) Run(ctx context.Context) error {
	log.Printf("agent: starting id=%s region=%s interval=%s", a.id, a.region, a.interval)

	// Deny access until the first authenticated entitlement snapshot arrives.
	if err := a.replaceEntitlements(ctx, true, 0, nil); err != nil {
		return fmt.Errorf("initialize fail-closed edge access: %w", err)
	}

	// DNS-control can restart or briefly return 5xx while initializing.
	// Stay idle and retry transient errors, but fail fast for invalid
	// credentials or bad configuration (HTTP 4xx except 429).
	if err := a.registerWithRetry(ctx, 2*time.Second, 30*time.Second); err != nil {
		return fmt.Errorf("register agent: %w", err)
	}

	a.syncRouteInventory(ctx)
	a.syncBackendHealth(ctx, true)
	if err := a.cycle(ctx); err != nil {
		log.Printf("agent: initial cycle failed: %v", err)
	}

	ticker := time.NewTicker(a.interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			a.syncRouteInventory(ctx)
			a.syncBackendHealth(ctx, false)
			if err := a.cycle(ctx); err != nil {
				log.Printf("agent: cycle failed: %v", err)
			}
		}
	}
}

func (a *Agent) register(ctx context.Context) error {
	return a.dnsClient.Register(
		ctx,
		a.id,
		a.region,
		a.sniCapacity,
		a.routeCapacity,
	)
}

// registerWithRetry does not proceed to polling/allocations until dns-control
// confirms registration. A persistent 500 keeps the process running and logs
// the server response so the actual upstream issue can be investigated.
func (a *Agent) registerWithRetry(ctx context.Context, initialDelay, maxDelay time.Duration) error {
	if initialDelay <= 0 {
		initialDelay = 2 * time.Second
	}
	if maxDelay < initialDelay {
		maxDelay = initialDelay
	}

	delay := initialDelay
	attempt := 0
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		attempt++
		err := a.register(ctx)
		if err == nil {
			if attempt > 1 {
				log.Printf("agent: registration recovered after %d attempts", attempt)
			}
			return nil
		}

		var statusErr *client.HTTPStatusError
		if errors.As(err, &statusErr) {
			if statusErr.StatusCode != http.StatusTooManyRequests && statusErr.StatusCode < 500 {
				return fmt.Errorf("permanent registration failure: %w", err)
			}
		} else if errors.Is(err, context.Canceled) && ctx.Err() != nil {
			return ctx.Err()
		}
		log.Printf("agent: registration attempt %d failed; retry in %s: %v", attempt, delay, err)

		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}

		if delay < maxDelay {
			if delay > maxDelay/2 {
				delay = maxDelay
			} else {
				delay *= 2
			}
		}
	}
}

func (a *Agent) cycle(ctx context.Context) error {
	if err := a.sendHeartbeat(ctx); err != nil {
		log.Printf("agent: heartbeat/reconcile failed: %v", err)
		// A disconnected control plane cannot extend stale authorizations.
		// Clear the kernel allowlist rather than retaining revoked clients.
		if revokeErr := a.replaceEntitlements(ctx, true, 0, nil); revokeErr != nil {
			return fmt.Errorf("heartbeat failed: %w; fail-closed revoke failed: %v", err, revokeErr)
		}
		return fmt.Errorf("heartbeat failed; access revoked: %w", err)
	}

	sniAvailable, routeAvailable := a.availableCapacity()
	if sniAvailable <= 0 && routeAvailable <= 0 {
		return nil
	}

	response, err := a.pollAllocations(ctx, sniAvailable, routeAvailable)
	if err != nil {
		return fmt.Errorf("poll dns-control: %w", err)
	}
	if len(response.Leases) == 0 {
		return nil
	}

	log.Printf("agent: received %d lease(s) revision=%d", len(response.Leases), response.Revision)
	for _, lease := range response.Leases {
		if err := a.processLease(ctx, lease); err != nil {
			log.Printf(
				"agent: process lease id=%s domain=%s type=%s: %v",
				lease.ID,
				lease.Domain,
				lease.Type,
				err,
			)
			if reportErr := a.reportFailure(ctx, lease); reportErr != nil {
				log.Printf("agent: report failure lease=%s: %v", lease.ID, reportErr)
			}
		}
	}
	return nil
}

func (a *Agent) processLease(ctx context.Context, lease client.Lease) error {
	switch lease.Type {
	case TypeSNI:
		if a.sniForwarder == nil {
			return fmt.Errorf("SNI listener and source-IP enforcement are not configured for lease %s", lease.ID)
		}
		return a.processSNILease(ctx, lease)
	case TypeRoute:
		return a.processRouteLease(ctx, lease)
	default:
		return fmt.Errorf("unsupported lease type %q", lease.Type)
	}
}

func (a *Agent) processSNILease(ctx context.Context, lease client.Lease) error {
	if a.sniForwarder == nil {
		return fmt.Errorf("SNI forwarding is not configured")
	}
	destinationIP := net.ParseIP(lease.DestinationIP)
	if destinationIP == nil {
		// Resolve through an independent upstream to avoid looping back through
		// WrapLink DNS, which may return the edge agent's own address.
		addresses, err := a.resolveLeaseOrigin(ctx, lease.Domain)
		if err != nil {
			return fmt.Errorf("resolve SNI destination for %s: %w", lease.Domain, err)
		}
		destinationIP = addresses[0]
		for _, address := range addresses {
			if ip := address.To4(); ip != nil {
				destinationIP = ip
				break
			}
		}
	}
	if destinationIP == nil {
		return fmt.Errorf("no IP SNI destination for %s", lease.Domain)
	}
	if a.countActive(TypeSNI) >= a.sniCapacity {
		return fmt.Errorf("SNI capacity exhausted")
	}

	result, err := a.sniAllocator.Allocate(ctx, lease.Domain)
	if err != nil {
		return fmt.Errorf("allocate SNI: %w", err)
	}

	if err := a.sniForwarder.Register(lease.Domain, net.JoinHostPort(destinationIP.String(), "443")); err != nil {
		_ = a.sniAllocator.Release(ctx, lease.Domain, result)
		return fmt.Errorf("register SNI forwarding: %w", err)
	}

	report := client.ReportRequest{
		AgentID:     a.id,
		LeaseID:     lease.ID,
		Success:     true,
		Address:     result.Address,
		AddressIPv6: result.AddressIPv6,
		SNI:         result.SNI,
	}
	if err := a.reportAllocation(ctx, report); err != nil {
		a.sniForwarder.Remove(lease.Domain)
		if releaseErr := a.sniAllocator.Release(ctx, lease.Domain, result); releaseErr != nil {
			log.Printf("agent: release SNI after report failure domain=%s: %v", lease.Domain, releaseErr)
		}
		return fmt.Errorf("report SNI allocation: %w", err)
	}

	activeLease := lease
	activeLease.Address = result.Address
	activeLease.SNI = result.SNI
	activeLease.AddressIPv6 = result.AddressIPv6

	a.mu.Lock()
	a.active[lease.ID] = activeLease
	a.mu.Unlock()

	log.Printf(
		"agent: SNI active domain=%s address=%s sni=%s lease=%s",
		activeLease.Domain,
		activeLease.Address,
		activeLease.SNI,
		activeLease.ID,
	)
	return nil
}

func (a *Agent) processRouteLease(ctx context.Context, lease client.Lease) error {
	// A versioned route is bound to one specific public IP by the backend.
	// Never fall back to the legacy hash allocator if that IP is missing.
	if lease.Generation > 0 && lease.Address == "" {
		return fmt.Errorf("route lease %s generation %d is missing its assigned public IP", lease.ID, lease.Generation)
	}
	if a.countActive(TypeRoute) >= a.routeCapacity {
		return fmt.Errorf("route capacity exhausted")
	}

	var result allocator.Result
	var err error
	if lease.Address != "" {
		assigned, ok := a.routeAllocator.(interface {
			AllocateAssigned(context.Context, string, string, string, uint16, uint16, string) (allocator.Result, error)
		})
		if !ok {
			return fmt.Errorf("route allocator cannot honor assigned edge address %s", lease.Address)
		}
		result, err = assigned.AllocateAssigned(ctx, lease.Domain, lease.DestinationIP, lease.Protocol, lease.DestinationPortStart, lease.DestinationPortEnd, lease.Address)
	} else {
		result, err = a.routeAllocator.Allocate(ctx, lease.Domain, lease.DestinationIP, lease.Protocol, lease.DestinationPortStart, lease.DestinationPortEnd)
	}
	if err != nil {
		return fmt.Errorf("allocate route: %w", err)
	}

	activeLease := lease
	activeLease.Address = result.Address
	activeLease.RouteID = result.RouteID
	activeLease.DestinationIP = result.DestinationIP
	activeLease.Protocol = result.Protocol
	activeLease.DestinationPortStart = result.DestinationPortStart
	activeLease.DestinationPortEnd = result.DestinationPortEnd

	if a.dataplane == nil {
		_ = a.routeAllocator.Release(ctx, lease.Domain, result)
		return fmt.Errorf("dataplane manager is nil")
	}
	if err := a.dataplane.Apply(ctx, activeLease); err != nil {
		_ = a.routeAllocator.Release(ctx, lease.Domain, result)
		return fmt.Errorf("apply route dataplane: %w", err)
	}

	report := client.ReportRequest{
		AgentID:    a.id,
		LeaseID:    lease.ID,
		Success:    true,
		Address:    activeLease.Address,
		RouteID:    activeLease.RouteID,
		Generation: lease.Generation,
	}
	if err := a.reportAllocation(ctx, report); err != nil {
		_ = a.dataplane.Remove(ctx, lease.ID)
		_ = a.routeAllocator.Release(ctx, lease.Domain, result)
		return fmt.Errorf("report route allocation: %w", err)
	}

	a.mu.Lock()
	a.active[lease.ID] = activeLease
	a.mu.Unlock()

	log.Printf(
		"agent: route active domain=%s address=%s destination=%s protocol=%s ports=%s route_id=%s lease=%s",
		activeLease.Domain,
		activeLease.Address,
		activeLease.DestinationIP,
		activeLease.Protocol,
		formatPortRange(activeLease.DestinationPortStart, activeLease.DestinationPortEnd),
		activeLease.RouteID,
		activeLease.ID,
	)
	return nil
}

func (a *Agent) reportFailure(ctx context.Context, lease client.Lease) error {
	return a.reportAllocation(ctx, client.ReportRequest{
		AgentID:    a.id,
		LeaseID:    lease.ID,
		Success:    false,
		Generation: lease.Generation,
	})
}

// sendHeartbeat is also the desired-state reconciliation step. It runs even
// with zero active leases so dns-control can track an idle edge as healthy.
func (a *Agent) sendHeartbeat(ctx context.Context) error {
	leaseIDs := a.activeLeaseIDs()
	entitlementRevision := a.currentEntitlementRevision()
	dnsLeaseIDs := leaseIDs
	if a.sharedAllocations != nil {
		dnsLeaseIDs = nil
	}

	response, err := a.dnsClient.Heartbeat(
		ctx,
		a.id,
		dnsLeaseIDs,
		entitlementRevision,
	)
	if err != nil {
		return err
	}

	if a.sharedAllocations == nil && a.backendHealth != nil {
		if a.adminDisabled {
			var errs []error
			for _, id := range leaseIDs {
				errs = append(errs, a.releaseLease(ctx, id))
			}
			errs = append(errs, a.replaceEntitlements(ctx, true, 0, nil))
			if err := errors.Join(errs...); err != nil {
				return err
			}
			a.backendHealth.Applied = a.adminVersion
			return client.ErrNodeDisabled
		}
	}
	// Apply the complete policy before refreshing access grants.
	if proxy, ok := a.sniForwarder.(interface {
		ReplacePolicy([]string, map[string]string, bool)
	}); ok {
		if response.BlockedDomains != nil {
			proxy.ReplacePolicy(response.BlockedDomains, response.GamingPolicies, response.GamingHijackAll)
		}
	} else if forwarder, ok := a.sniForwarder.(interface{ ReplaceBlockList([]string) }); ok {
		if response.BlockedDomains != nil {
			forwarder.ReplaceBlockList(response.BlockedDomains)
		}
	}

	var reconcileErrs []error

	if a.sharedAllocations != nil {
		release, err := a.sharedAllocations.Heartbeat(ctx, leaseIDs)
		if errors.Is(err, client.ErrNodeDisabled) {
			for _, id := range leaseIDs {
				reconcileErrs = append(reconcileErrs, a.releaseLease(ctx, id))
			}
			if releaseErr := errors.Join(reconcileErrs...); releaseErr != nil {
				return releaseErr
			}
			if revokeErr := a.replaceEntitlements(ctx, true, 0, nil); revokeErr != nil {
				return revokeErr
			}
			a.sharedAllocations.Applied()
			return err
		}
		if err != nil {
			return err
		}
		response.ReleaseLeaseIDs = release
	}
	if !response.EntitlementEnforced {
		if err := a.replaceEntitlements(ctx, true, 0, nil); err != nil {
			return fmt.Errorf("disable unsafe access: %w", err)
		}
		return fmt.Errorf("dns-control did not enable entitlement enforcement")
	}

	if a.entitlementSyncRequired(response) {
		if err := a.replaceEntitlements(
			ctx,
			response.EntitlementEnforced,
			response.EntitlementRevision,
			response.Entitlements,
		); err != nil {
			reconcileErrs = append(reconcileErrs, err)
		}
	}

	for _, leaseID := range response.ReleaseLeaseIDs {
		if err := a.releaseLease(ctx, leaseID); err != nil {
			reconcileErrs = append(reconcileErrs, fmt.Errorf("release lease %s: %w", leaseID, err))
		}
	}

	if !response.Registered {
		if err := a.register(ctx); err != nil {
			reconcileErrs = append(reconcileErrs, fmt.Errorf("re-register agent: %w", err))
		} else {
			log.Printf("agent: re-registered after dns-control state reset")
		}
	}

	err = errors.Join(reconcileErrs...)
	if err == nil && a.sharedAllocations == nil && a.backendHealth != nil {
		a.backendHealth.Applied = a.adminVersion
	}
	if err == nil && a.sharedAllocations != nil {
		a.sharedAllocations.Applied()
	}
	return err
}

func (a *Agent) entitlementSyncRequired(response client.HeartbeatResponse) bool {
	a.mu.RLock()
	defer a.mu.RUnlock()

	return !a.entitlementConfigured ||
		a.entitlementEnforced != response.EntitlementEnforced ||
		a.entitlementRevision != response.EntitlementRevision
}

func (a *Agent) replaceEntitlements(
	ctx context.Context,
	enforced bool,
	revision uint64,
	grants []client.AccessGrant,
) error {
	if a.dataplane == nil {
		return fmt.Errorf("dataplane manager is nil")
	}

	// Reject ambiguous source-IP ownership before updating either authorizer.
	// A failed validation also revokes previously installed grants.
	seen := make(map[string]client.AccessGrant, len(grants))
	grants = append([]client.AccessGrant(nil), grants...)
	for i, grant := range grants {
		if ip := net.ParseIP(grant.ClientIP); ip != nil {
			grant.ClientIP = ip.String()
			grants[i] = grant
		}
		if previous, ok := seen[grant.ClientIP]; ok &&
			(previous.EntitlementID != grant.EntitlementID || previous.SubscriptionID != grant.SubscriptionID) {
			kernelErr := a.dataplane.ReplaceAccessGrants(ctx, true, nil)
			var sniErr error
			if a.entitlementObserver != nil {
				sniErr = a.entitlementObserver.Replace(true, nil)
			}
			a.mu.Lock()
			a.entitlementConfigured = false
			a.entitlementEnforced = true
			a.entitlementRevision = 0
			a.entitlements = make(map[string]client.AccessGrant)
			a.mu.Unlock()
			return errors.Join(fmt.Errorf("conflicting entitlement owners for client IP %s", grant.ClientIP),
				wrapRevocationError("revoke kernel access", kernelErr),
				wrapRevocationError("revoke SNI access", sniErr))
		}
		seen[grant.ClientIP] = grant
	}

	if err := a.dataplane.ReplaceAccessGrants(ctx, enforced, grants); err != nil {
		// The dataplane may have partially applied a snapshot before failing.
		// Revoke both authorizers and require a fresh revision on recovery.
		kernelErr := a.dataplane.ReplaceAccessGrants(ctx, true, nil)
		var sniErr error
		if a.entitlementObserver != nil {
			sniErr = a.entitlementObserver.Replace(true, nil)
		}
		a.mu.Lock()
		a.entitlementConfigured = false
		a.entitlementEnforced = true
		a.entitlementRevision = 0
		a.entitlements = make(map[string]client.AccessGrant)
		a.mu.Unlock()
		return errors.Join(fmt.Errorf("apply entitlement revision %d: %w", revision, err),
			wrapRevocationError("revoke kernel access", kernelErr),
			wrapRevocationError("revoke SNI access", sniErr))
	}

	if a.entitlementObserver != nil {
		if err := a.entitlementObserver.Replace(enforced, grants); err != nil {
			// A partially applied revision must never be acknowledged. Clear both
			// authorizers and mark local state unsynchronized for the next poll.
			kernelErr := a.dataplane.ReplaceAccessGrants(ctx, true, nil)
			sniErr := a.entitlementObserver.Replace(true, nil)
			a.mu.Lock()
			a.entitlementConfigured = false
			a.entitlementEnforced = true
			a.entitlementRevision = 0
			a.entitlements = make(map[string]client.AccessGrant)
			a.mu.Unlock()
			return errors.Join(fmt.Errorf("synchronize SNI authorizer: %w", err),
				wrapRevocationError("revoke kernel access", kernelErr),
				wrapRevocationError("revoke SNI access", sniErr))
		}
	}

	items := make(map[string]client.AccessGrant, len(grants))
	for _, grant := range grants {
		items[grant.ClientIP] = grant
	}

	a.mu.Lock()
	a.entitlementConfigured = true
	a.entitlementEnforced = enforced
	a.entitlementRevision = revision
	a.entitlements = items
	a.mu.Unlock()

	log.Printf(
		"agent: entitlement access synchronized enforced=%t revision=%d clients=%d",
		enforced,
		revision,
		len(items),
	)
	return nil
}

func wrapRevocationError(operation string, err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%s: %w", operation, err)
}

func (a *Agent) currentEntitlementRevision() uint64 {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.entitlementRevision
}

func (a *Agent) releaseLease(ctx context.Context, leaseID string) error {
	a.mu.RLock()
	lease, ok := a.active[leaseID]
	a.mu.RUnlock()
	if !ok {
		return nil
	}

	result := allocator.Result{
		Address:              lease.Address,
		SNI:                  lease.SNI,
		RouteID:              lease.RouteID,
		DestinationIP:        lease.DestinationIP,
		Protocol:             lease.Protocol,
		DestinationPortStart: lease.DestinationPortStart,
		DestinationPortEnd:   lease.DestinationPortEnd,
	}

	switch lease.Type {
	case TypeSNI:
		if a.sniForwarder != nil {
			a.sniForwarder.Remove(lease.Domain)
		}
		if err := a.sniAllocator.Release(ctx, lease.Domain, result); err != nil {
			return err
		}
	case TypeRoute:
		if a.dataplane == nil {
			return fmt.Errorf("dataplane manager is nil")
		}
		if err := a.dataplane.Remove(ctx, lease.ID); err != nil {
			return err
		}
		if err := a.routeAllocator.Release(ctx, lease.Domain, result); err != nil {
			return err
		}
	default:
		return fmt.Errorf("unsupported lease type %q", lease.Type)
	}

	a.mu.Lock()
	delete(a.active, leaseID)
	a.mu.Unlock()

	log.Printf("agent: released lease=%s domain=%s type=%s", lease.ID, lease.Domain, lease.Type)
	return nil
}

func (a *Agent) activeLeaseIDs() []string {
	a.mu.RLock()
	defer a.mu.RUnlock()

	leaseIDs := make([]string, 0, len(a.active))
	for id := range a.active {
		leaseIDs = append(leaseIDs, id)
	}
	return leaseIDs
}

func (a *Agent) availableCapacity() (int, int) {
	a.mu.RLock()
	defer a.mu.RUnlock()

	sniUsed := 0
	routeUsed := 0
	for _, lease := range a.active {
		switch lease.Type {
		case TypeSNI:
			sniUsed++
		case TypeRoute:
			routeUsed++
		}
	}

	sniAvailable := a.sniCapacity - sniUsed
	routeAvailable := a.routeCapacity - routeUsed
	if sniAvailable < 0 {
		sniAvailable = 0
	}
	if routeAvailable < 0 {
		routeAvailable = 0
	}
	return sniAvailable, routeAvailable
}

func (a *Agent) countActive(leaseType string) int {
	a.mu.RLock()
	defer a.mu.RUnlock()

	count := 0
	for _, lease := range a.active {
		if lease.Type == leaseType {
			count++
		}
	}
	return count
}

func formatPortRange(start, end uint16) string {
	if start == 0 && end == 0 {
		return "all"
	}
	if start == end {
		return fmt.Sprintf("%d", start)
	}
	return fmt.Sprintf("%d-%d", start, end)
}

func (a *Agent) resolveLeaseOrigin(ctx context.Context, domain string) ([]net.IP, error) {
	if a.originDNSMode == "dns_control" {
		origin, err := a.dnsClient.ResolveOriginIPv4(ctx, domain)
		if err != nil {
			origin, err = a.dnsClient.ResolveOriginIPv6(ctx, domain)
			if err != nil {
				return nil, err
			}
		}
		ip := net.ParseIP(origin)
		if ip == nil {
			return nil, fmt.Errorf("DNS Control returned invalid origin address")
		}
		return []net.IP{ip}, nil
	}
	return a.resolveSNI(ctx, domain)
}

func (a *Agent) resolveSNI(ctx context.Context, domain string) ([]net.IP, error) {
	servers := a.upstreamDNS
	if len(servers) == 0 {
		servers = []string{"1.1.1.1:53", "8.8.8.8:53"}
	}
	var lastErr error
	for _, server := range servers {
		for _, protocol := range []string{"udp", "tcp"} {
			upstream := server
			network := protocol
			resolver := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, upstream)
			}}
			lookupCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
			ips, err := resolver.LookupIP(lookupCtx, "ip", strings.TrimSuffix(domain, ".")+".")
			cancel()
			if err == nil && len(ips) > 0 {
				return ips, nil
			}
			if err != nil {
				lastErr = fmt.Errorf("upstream %s/%s: %w", upstream, network, err)
			}
		}
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no address records returned")
	}
	return nil, lastErr
}

// RouteReadiness describes configuration prerequisites, not dataplane reachability.
// A healthy dataplane must be checked separately before advertising full health.
type RouteReadiness struct {
	Enabled             bool
	InventoryConfigured bool
	PublicIPCount       int
	DataplaneConfigured bool
	ReadyForHealthProbe bool
}

func (a *Agent) routeReadiness() RouteReadiness {
	r := RouteReadiness{
		Enabled:             a.routeCapacity > 0,
		InventoryConfigured: a.routeInventory != nil,
		PublicIPCount:       len(a.routePublicIPs),
		DataplaneConfigured: a.dataplane != nil,
	}
	r.ReadyForHealthProbe = r.Enabled && r.InventoryConfigured && r.PublicIPCount > 0 && r.DataplaneConfigured
	return r
}

func (a *Agent) syncBackendHealth(ctx context.Context, initial bool) {
	if a.backendHealth == nil {
		return
	}
	a.backendHealth.State = func(disabled bool, version string) { a.adminDisabled = disabled; a.adminVersion = version }
	var err error
	if initial {
		err = a.backendHealth.Register(ctx, a.id, a.region, a.sniCapacity, a.routeCapacity)
	} else {
		err = a.backendHealth.Heartbeat(ctx, a.id)
		if inventory.IsUnknownAgent(err) {
			// Re-register only when Backend reports the agent is unknown.
			err = a.backendHealth.Register(ctx, a.id, a.region, a.sniCapacity, a.routeCapacity)
		}
	}
	if err != nil {
		if a.sharedAllocations == nil {
			a.adminDisabled = true
			a.adminVersion = ""
		}
		log.Printf("agent: Backend health synchronization failed: %v", err)
	}
	readiness := a.routeReadiness()
	log.Printf("agent: Full Route prerequisites enabled=%t inventory_configured=%t public_ip_count=%d dataplane_configured=%t ready_for_probe=%t", readiness.Enabled, readiness.InventoryConfigured, readiness.PublicIPCount, readiness.DataplaneConfigured, readiness.ReadyForHealthProbe)
}
