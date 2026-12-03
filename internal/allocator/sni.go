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
	assigned  map[string]Result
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
		if ip, err := netip.ParseAddr(address); err == nil && !reserved[ip.Unmap()] {
			unreserved = append(unreserved, address)
		}
	}

	// Preserve shared-address deployments that have no separate SNI address.
	if len(reserved) > 0 && len(unreserved) > 0 {
		cleaned = unreserved
	}

	return &SNI{
		addresses: cleaned,
		assigned:  make(map[string]Result),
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

	if result, ok := a.assigned[domain]; ok {
		return result, nil
	}

	if len(a.addresses) == 0 {
		return Result{}, fmt.Errorf(
			"no edge addresses available",
		)
	}

	var v4, v6 []string
	for _, address := range a.addresses {
		ip, err := netip.ParseAddr(address)
		if err != nil {
			return Result{}, fmt.Errorf("invalid SNI address %q", address)
		}
		if ip.Unmap().Is4() {
			v4 = append(v4, ip.Unmap().String())
		} else {
			v6 = append(v6, ip.String())
		}
	}
	result := Result{SNI: domain}
	index := hash(domain)
	if len(v4) > 0 {
		result.Address = v4[index%uint32(len(v4))]
	}
	if len(v6) > 0 {
		result.AddressIPv6 = v6[index%uint32(len(v6))]
		if result.Address == "" {
			result.Address = result.AddressIPv6
			result.AddressIPv6 = ""
		}
	}
	a.assigned[domain] = result
	return result, nil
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
