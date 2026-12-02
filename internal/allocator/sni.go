package allocator

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"sync"
)

type SNI struct {
	mu        sync.Mutex
	addresses []string
	assigned  map[string]string
}

func NewSNI(addresses, routeAddresses []string) *SNI {
	cleaned := make([]string, 0, len(addresses))
	unreserved := make([]string, 0, len(addresses))
	reserved := make(map[netip.Addr]bool, len(routeAddresses))
	for _, address := range routeAddresses {
		if ip, err := netip.ParseAddr(strings.TrimSpace(address)); err == nil {
			reserved[ip.Unmap()] = true
		}
	}

	for _, address := range addresses {
		address = strings.TrimSpace(address)

		if address == "" {
			continue
		}

		cleaned = append(cleaned, address)
		if ip, err := netip.ParseAddr(address); err == nil && ip.Unmap().Is4() && !reserved[ip.Unmap()] {
			unreserved = append(unreserved, address)
		}
	}

	// Preserve shared-address deployments that have no separate SNI IPv4.
	if len(reserved) > 0 && len(unreserved) > 0 {
		cleaned = unreserved
	}

	return &SNI{
		addresses: cleaned,
		assigned:  make(map[string]string),
	}
}

func (a *SNI) Allocate(
	_ context.Context,
	domain string,
) (Result, error) {
	domain = normalize(domain)

	if domain == "" {
		return Result{}, fmt.Errorf(
			"domain is empty",
		)
	}

	a.mu.Lock()
	defer a.mu.Unlock()

	if address, ok := a.assigned[domain]; ok {
		return Result{
			Address: address,
			SNI:     domain,
		}, nil
	}

	if len(a.addresses) == 0 {
		return Result{}, fmt.Errorf(
			"no edge addresses available",
		)
	}

	index := hash(domain) % uint32(len(a.addresses))
	address := a.addresses[index]

	a.assigned[domain] = address

	return Result{
		Address: address,
		SNI:     domain,
	}, nil
}

func (a *SNI) Release(
	_ context.Context,
	domain string,
	_ Result,
) error {
	domain = normalize(domain)

	a.mu.Lock()
	defer a.mu.Unlock()

	delete(a.assigned, domain)

	return nil
}
