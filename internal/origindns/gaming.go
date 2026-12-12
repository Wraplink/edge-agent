package origindns

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"github.com/wraplink/edge-agent/internal/protection"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// GamingResolver resolves through independent upstreams and returns a pinned
// IP literal, never a hostname that could be resolved again during dialing.
type GamingResolver struct {
	Upstreams      []string
	Excluded       []netip.Addr
	mu             sync.Mutex
	cache          map[string]gamingCacheEntry
	candidateCache map[string]gamingCandidateEntry
}

func (r *GamingResolver) Resolve(ctx context.Context, name string) (string, error) {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	if !validGamingName(name) {
		return "", fmt.Errorf("invalid gaming hostname")
	}
	if err := ValidateUpstreams(r.Upstreams); err != nil {
		return "", err
	}
	r.mu.Lock()
	entry, found := r.cache[name]
	r.mu.Unlock()
	if found && !protection.Current().Active("gaming") && time.Now().Before(entry.expires) && r.allowed(entry.address) {
		return net.JoinHostPort(entry.address.String(), "443"), nil
	}
	for _, server := range r.Upstreams {
		for _, kind := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA} {
			address, ttl, err := r.lookup(ctx, server, name, kind)
			if errors.Is(err, errContent) {
				return "", err
			}
			if err != nil {
				continue
			}
			if ttl > 0 && !protection.Current().Active("gaming") {
				r.mu.Lock()
				if r.cache == nil || len(r.cache) >= 4096 {
					r.cache = make(map[string]gamingCacheEntry)
				}
				r.cache[name] = gamingCacheEntry{address: address, expires: time.Now().Add(time.Duration(min(ttl, 60)) * time.Second)}
				r.mu.Unlock()
			}
			return net.JoinHostPort(address.String(), "443"), nil
		}
	}
	return "", fmt.Errorf("no permitted gaming origin")
}

func validGamingName(name string) bool {
	if len(name) > 253 || !strings.Contains(name, ".") || net.ParseIP(name) != nil {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

var blockedGamingNetworks = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"),
}

func (r *GamingResolver) allowed(address netip.Addr) bool {
	address = address.Unmap()
	if !address.IsGlobalUnicast() || address.IsPrivate() || address.Zone() != "" {
		return false
	}
	for _, prefix := range blockedGamingNetworks {
		if prefix.Contains(address) {
			return false
		}
	}
	for _, excluded := range r.Excluded {
		if address == excluded.Unmap() {
			return false
		}
	}
	return true
}

var errContent = errors.New("gaming alias denied")

type gamingCacheEntry struct {
	address netip.Addr
	expires time.Time
}

func (r *GamingResolver) lookup(ctx context.Context, server, name string, kind dnsmessage.Type) (netip.Addr, uint32, error) {
	addresses, ttl, err := r.lookupCandidates(ctx, server, name, kind)
	if err != nil {
		return netip.Addr{}, 0, err
	}
	return addresses[0], ttl, nil
}

func (r *GamingResolver) lookupCandidates(ctx context.Context, server, name string, kind dnsmessage.Type) ([]netip.Addr, uint32, error) {
	qname, err := dnsmessage.NewName(name + ".")
	if err != nil {
		return nil, 0, err
	}
	var randomID [2]byte
	if _, err := rand.Read(randomID[:]); err != nil {
		return nil, 0, err
	}
	question := dnsmessage.Question{Name: qname, Type: kind, Class: dnsmessage.ClassINET}
	query := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: binary.BigEndian.Uint16(randomID[:]), RecursionDesired: true},
		Questions: []dnsmessage.Question{question},
	}
	wire, err := query.Pack()
	if err != nil {
		return nil, 0, err
	}
	wire, err = exchange(ctx, server, wire)
	if err != nil {
		return nil, 0, err
	}
	var reply dnsmessage.Message
	if err := reply.Unpack(wire); err != nil {
		return nil, 0, err
	}
	if !reply.Response || reply.Truncated || reply.OpCode != 0 || reply.ID != query.ID || reply.RCode != dnsmessage.RCodeSuccess || len(reply.Questions) != 1 || reply.Questions[0] != question {
		return nil, 0, fmt.Errorf("invalid gaming DNS response")
	}
	current := name + "."
	ttl := ^uint32(0)
	for range 16 {
		next := ""
		var addresses []netip.Addr
		for _, answer := range reply.Answers {
			if answer.Header.Class != dnsmessage.ClassINET || !strings.EqualFold(answer.Header.Name.String(), current) {
				continue
			}
			var address netip.Addr
			switch body := answer.Body.(type) {
			case *dnsmessage.CNAMEResource:
				next = body.CNAME.String()
				decision := protection.Current().Check("gaming", next)
				if decision.Deny || decision.Target != "" {
					return nil, 0, errContent
				}
				ttl = min(ttl, answer.Header.TTL)
			case *dnsmessage.AResource:
				if kind == dnsmessage.TypeA {
					address = netip.AddrFrom4(body.A)
				}
			case *dnsmessage.AAAAResource:
				if kind == dnsmessage.TypeAAAA {
					address = netip.AddrFrom16(body.AAAA)
				}
			}
			if address.IsValid() && r.allowed(address) {
				addresses = append(addresses, address.Unmap())
				ttl = min(ttl, answer.Header.TTL)
			}
		}
		if len(addresses) > 0 {
			return addresses, ttl, nil
		}
		if next == "" {
			break
		}
		current = next
	}
	return nil, 0, fmt.Errorf("no permitted address in DNS answer")
}

type gamingCandidateEntry struct {
	addresses []netip.Addr
	expires   time.Time
}

// ResolveCandidates returns validated pinned destinations from both address families.
func (r *GamingResolver) ResolveCandidates(ctx context.Context, name string) ([]string, error) {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	if !validGamingName(name) {
		return nil, fmt.Errorf("invalid gaming hostname")
	}
	if err := ValidateUpstreams(r.Upstreams); err != nil {
		return nil, err
	}
	r.mu.Lock()
	entry, found := r.candidateCache[name]
	r.mu.Unlock()
	if found && !protection.Current().Active("gaming") && time.Now().Before(entry.expires) {
		var targets []string
		for _, address := range entry.addresses {
			if r.allowed(address) {
				targets = append(targets, net.JoinHostPort(address.String(), "443"))
			}
		}
		if len(targets) > 0 {
			return targets, nil
		}
	}
	var targets []string
	var resolved []netip.Addr
	seen := make(map[netip.Addr]bool)
	ttl := uint32(60)
	var lastErr error
	for _, kind := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA} {
		for _, server := range r.Upstreams {
			addresses, answerTTL, err := r.lookupCandidates(ctx, server, name, kind)
			if errors.Is(err, errContent) {
				return nil, err
			}
			if err != nil {
				lastErr = fmt.Errorf("upstream %s type %v: %w", server, kind, err)
				continue
			}
			ttl = min(ttl, answerTTL)
			for _, address := range addresses {
				if !seen[address] {
					seen[address] = true
					resolved = append(resolved, address)
					targets = append(targets, net.JoinHostPort(address.String(), "443"))
				}
			}
			break
		}
	}
	if len(targets) == 0 {
		return nil, fmt.Errorf("no permitted gaming origin: %v", lastErr)
	}
	if ttl > 0 && !protection.Current().Active("gaming") {
		r.mu.Lock()
		if r.candidateCache == nil || len(r.candidateCache) >= 4096 {
			r.candidateCache = make(map[string]gamingCandidateEntry)
		}
		r.candidateCache[name] = gamingCandidateEntry{
			addresses: resolved,
			expires:   time.Now().Add(time.Duration(ttl) * time.Second),
		}
		r.mu.Unlock()
	}
	return targets, nil
}
