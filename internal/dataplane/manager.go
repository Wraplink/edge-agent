package dataplane

import (
	"context"
	"errors"
	"fmt"
	"net"
	"reflect"
	"sync"

	"github.com/google/nftables"

	"github.com/wraplink/edge-agent/internal/client"
	"github.com/wraplink/edge-agent/internal/usage"
)

type Manager struct {
	quotaRefresh sync.Mutex
	mu           sync.Mutex

	nft           *NFT
	nftIPv6       *NFT
	prepareEgress func(context.Context, string) error

	active map[string]client.Lease
}

func NewManager(localOutput ...bool) (*Manager, error) {
	nft, err := NewNFT(localOutput...)
	if err != nil {
		return nil, err
	}

	return &Manager{
		nft:    nft,
		active: make(map[string]client.Lease),
	}, nil
}

func (m *Manager) ReplaceAccessGrants(
	ctx context.Context,
	enforced bool,
	grants []client.AccessGrant,
) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if m.nft == nil {
		return fmt.Errorf("nft dataplane is not configured")
	}

	var v4, v6 []client.AccessGrant
	for _, grant := range grants {
		ip := net.ParseIP(grant.ClientIP)
		if ip == nil {
			return fmt.Errorf("invalid access grant IP %q", grant.ClientIP)
		}
		grant.ClientIP = ip.String()
		if ip.To4() != nil {
			v4 = append(v4, grant)
		} else {
			v6 = append(v6, grant)
		}
	}
	v4Err := m.nft.ReplaceAllowedSources(ctx, enforced, v4)
	if m.nftIPv6 == nil {
		return v4Err
	}
	return errors.Join(v4Err, m.nftIPv6.ReplaceAllowedSources(ctx, enforced, v6))
}

func (m *Manager) Apply(
	ctx context.Context,
	lease client.Lease,
) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	// Only route leases are handled by nftables.
	if lease.Type != "route" {
		return nil
	}

	if lease.ID == "" {
		return fmt.Errorf("lease id is required")
	}

	if lease.Address == "" {
		return fmt.Errorf("lease %s has no edge address", lease.ID)
	}
	if lease.DestinationIP == "" {
		return fmt.Errorf("lease %s has no destination IP", lease.ID)
	}
	if lease.Protocol != "tcp" && lease.Protocol != "udp" && lease.Protocol != "tcp_udp" {
		return fmt.Errorf("lease %s has invalid protocol %q", lease.ID, lease.Protocol)
	}

	if lease.DestinationPortStart != 0 || lease.DestinationPortEnd != 0 {
		if lease.DestinationPortStart == 0 {
			return fmt.Errorf("lease %s has invalid destination port range: start is 0", lease.ID)
		}
		if lease.DestinationPortEnd == 0 {
			return fmt.Errorf("lease %s has invalid destination port range: end is 0", lease.ID)
		}
		if lease.DestinationPortStart > lease.DestinationPortEnd {
			return fmt.Errorf(
				"lease %s has invalid destination port range: %d-%d",
				lease.ID,
				lease.DestinationPortStart,
				lease.DestinationPortEnd,
			)
		}
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if previous, exists := m.active[lease.ID]; exists && reflect.DeepEqual(previous, lease) {
		return nil
	}

	if err := validateLease(lease); err != nil {
		return err
	}
	if previous, exists := m.active[lease.ID]; exists && m.routeNFT(previous.Address) != m.routeNFT(lease.Address) {
		if err := m.routeNFT(previous.Address).RemoveRoute(ctx, previous); err != nil {
			return err
		}
		delete(m.active, lease.ID)
	}
	if m.prepareEgress != nil {
		if err := m.prepareEgress(ctx, lease.Address); err != nil {
			return fmt.Errorf("prepare Full Route egress for %s: %w", lease.Address, err)
		}
	}
	if err := m.routeNFT(lease.Address).AddRoute(ctx, lease); err != nil {
		return fmt.Errorf("add nft route %s: %w", lease.ID, err)
	}

	m.active[lease.ID] = lease
	return nil
}

func (m *Manager) Remove(
	ctx context.Context,
	leaseID string,
) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if leaseID == "" {
		return fmt.Errorf("lease id is required")
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	lease, ok := m.active[leaseID]
	if !ok {
		return nil
	}

	if err := m.routeNFT(lease.Address).RemoveRoute(ctx, lease); err != nil {
		return fmt.Errorf("remove nft route %s: %w", leaseID, err)
	}

	delete(m.active, leaseID)
	return nil
}

func (m *Manager) EnableRouteUsage() {
	m.nft.usageEnabled = true
	if m.nftIPv6 != nil {
		m.nftIPv6.usageEnabled = true
	}
}

func (m *Manager) SampleRouteUsage(ctx context.Context, outbox *usage.Outbox, agentID string) error {
	if m.nftIPv6 == nil {
		return m.nft.SampleRouteUsage(ctx, outbox, agentID)
	}
	return sampleRouteUsage(ctx, outbox, agentID, m.nft, m.nftIPv6)
}

func (m *Manager) EnableIPv6Routes(addresses []string) error {
	for _, address := range addresses {
		if ip := net.ParseIP(address); ip != nil && ip.To4() == nil {
			nft, err := newNFT(nftables.TableFamilyIPv6, m.nft.localOutputEnabled)
			if err != nil {
				return err
			}
			m.nftIPv6 = nft
			break
		}
	}
	return nil
}

func (m *Manager) routeNFT(address string) *NFT {
	if m.nftIPv6 != nil && net.ParseIP(address).To4() == nil {
		return m.nftIPv6
	}
	return m.nft
}
