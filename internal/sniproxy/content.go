package sniproxy

import (
	"context"
	"github.com/wraplink/edge-agent/internal/protection"
	"net/netip"
	"time"
)

// An SNI listener cannot safely change an already selected full-route or
// dynamic upstream to a restricted provider. Require fresh restricted DNS.
func (p *Proxy) contentDenied(ip, name string) bool {
	state := protection.Current()
	if state == nil {
		return false
	}
	mode := "developer"
	if p.Access.GamingAllowed(ip) {
		mode = "gaming"
	}
	decision := state.Check(mode, name)
	protection.Record(decision)
	return decision.Deny || decision.Target != ""
}
func (p *Proxy) blockedOrigin(client, target string) bool {
	addr, err := netip.ParseAddrPort(target)
	if err != nil || protection.Current() == nil {
		return false
	}
	mode := "developer"
	if p.Access.GamingAllowed(client) {
		mode = "gaming"
	}
	hit := protection.Current().SocialIP(mode, addr.Addr())
	protection.Record(hit)
	return hit.Deny
}
func (p *Proxy) WatchContent(ctx context.Context) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			for _, s := range p.ActiveSessions() {
				if p.contentDenied(s.ClientIP, s.Domain) || p.blockedOrigin(s.ClientIP, s.origin) {
					p.DisconnectSession(s.ID)
				}
			}
		}
	}
}
