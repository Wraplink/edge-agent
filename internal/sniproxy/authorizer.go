package sniproxy

import (
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/wraplink/edge-agent/internal/client"
)

// Authorizer maintains the currently valid source IP entitlements.
// A zero-value Authorizer denies all clients.
type Authorizer struct {
	mu            sync.RWMutex
	enforced      bool
	grants        map[string]time.Time
	subscriptions map[string]string
	gaming        map[string]time.Time
	version       uint64
}

func (a *Authorizer) Replace(enforced bool, grants []client.AccessGrant) error {
	next := make(map[string]time.Time, len(grants))
	subscriptions := make(map[string]string, len(grants))
	gaming := make(map[string]time.Time, len(grants))
	restricted := make(map[string]bool, len(grants))
	for _, grant := range grants {
		ip := net.ParseIP(grant.ClientIP)
		if ip == nil {
			return fmt.Errorf("invalid client IP %q", grant.ClientIP)
		}
		key := ip.String()
		if previous, ok := subscriptions[key]; ok && previous != grant.SubscriptionID {
			subscriptions[key] = ""
		} else {
			subscriptions[key] = grant.SubscriptionID
		}
		if grant.ConnectionMode != "gaming" {
			restricted[key] = true
		} else if grant.ExpiresAt.After(gaming[key]) {
			gaming[key] = grant.ExpiresAt
		}
		if expiry, ok := next[key]; !ok || grant.ExpiresAt.After(expiry) {
			next[key] = grant.ExpiresAt
		}
	}
	for key := range restricted {
		delete(gaming, key)
	}
	a.mu.Lock()
	a.gaming = gaming
	a.enforced = enforced
	a.grants = next
	a.subscriptions = subscriptions
	a.version++
	a.mu.Unlock()
	return nil
}

func (a *Authorizer) Allowed(ip string) bool {
	_, ok := a.authorize(ip)
	return ok
}

// Read the owner and expiry from the same grant snapshot before reading TLS.
func (a *Authorizer) authorize(ip string) (string, bool) {
	parsed := net.ParseIP(strings.TrimSpace(ip))
	if parsed == nil {
		return "", false
	}
	key := parsed.String()
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.subscriptions[key], a.enforced && time.Now().Before(a.grants[key])
}

// GamingAllowed requires an explicit, unexpired gaming grant.
func (a *Authorizer) GamingAllowed(ip string) bool {
	parsed := net.ParseIP(strings.TrimSpace(ip))
	if parsed == nil {
		return false
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.enforced && time.Now().Before(a.gaming[parsed.String()])
}

func (a *Authorizer) Version() uint64 {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.version
}

// AccessEntry describes a currently effective source-IP grant.
type AccessEntry struct {
	ClientIP  string    `json:"client_ip"`
	ExpiresAt time.Time `json:"expires_at"`
}

// Snapshot returns a copy without exposing internal mutable state.
func (a *Authorizer) Snapshot() (bool, uint64, []AccessEntry) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	entries := make([]AccessEntry, 0, len(a.grants))
	now := time.Now()
	if a.enforced {
		for ip, expiry := range a.grants {
			if now.Before(expiry) {
				entries = append(entries, AccessEntry{ClientIP: ip, ExpiresAt: expiry})
			}
		}
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].ClientIP < entries[j].ClientIP })
	return a.enforced, a.version, entries
}
