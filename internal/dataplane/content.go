package dataplane

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"github.com/wraplink/edge-agent/internal/client"
	"github.com/wraplink/edge-agent/internal/protection"
)

// Match the assigned edge tuple before DNAT. Origin addresses may be shared.
func contentExpressions(l client.Lease, proto byte, set *nftables.Set) []expr.Any {
	ip := addressBytes(net.ParseIP(l.Address))
	src, dst, size := addressLayout(ip)
	terms := []expr.Any{
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: dst, Len: size},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: ip},
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: src, Len: size},
		&expr.Lookup{SourceRegister: 1, SetName: set.Name, SetID: set.ID},
		&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{proto}},
	}
	if lo, hi := destinationPortRange(l); lo != 0 || hi != 0 {
		terms = append(terms, &expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2}, &expr.Cmp{Op: expr.CmpOpGte, Register: 1, Data: binaryutil.BigEndian.PutUint16(lo)}, &expr.Cmp{Op: expr.CmpOpLte, Register: 1, Data: binaryutil.BigEndian.PutUint16(hi)})
	}
	return append(terms, &expr.Verdict{Kind: expr.VerdictDrop})
}

// Queue guards in the same netlink batch as grants or route additions.
func (n *NFT) queueContent(grants []client.AccessGrant, extra *client.Lease) error {
	state := protection.Current()
	if state == nil {
		return nil
	}
	chains := []*nftables.Chain{}
	for _, hook := range []*nftables.ChainHook{nftables.ChainHookPrerouting, nftables.ChainHookOutput} {
		name := "content_in"
		if hook == nftables.ChainHookOutput {
			name = "content_out"
		}
		chain := n.conn.AddChain(&nftables.Chain{Name: name, Table: n.table, Hooknum: hook, Priority: nftables.ChainPriorityMangle, Type: nftables.ChainTypeFilter})
		n.conn.FlushChain(chain)
		if hook == nftables.ChainHookOutput && !n.localOutputEnabled {
			continue
		}
		chains = append(chains, chain)
	}
	for _, mode := range []string{"gaming", "developer", "proxy"} {
		key := nftables.TypeIPAddr
		if n.table.Family == nftables.TableFamilyIPv6 {
			key = nftables.TypeIP6Addr
		}
		set := &nftables.Set{Table: n.table, Name: "content_" + mode, KeyType: key}
		if e := n.conn.AddSet(set, nil); e != nil {
			return e
		}
		n.conn.FlushSet(set)
		if !state.Active(mode) {
			continue
		}
		var sources []nftables.SetElement
		seen := map[string]bool{}
		for _, g := range grants {
			m := g.ConnectionMode
			if m != "gaming" && m != "proxy" {
				m = "developer"
			}
			if m == mode && !seen[g.ClientIP] {
				seen[g.ClientIP] = true
				sources = append(sources, nftables.SetElement{Key: addressBytes(net.ParseIP(g.ClientIP))})
			}
		}
		if len(sources) == 0 {
			continue
		}
		if err := n.conn.SetAddElements(set, sources); err != nil {
			return err
		}
		add := func(l client.Lease) {
			ip, _ := netip.ParseAddr(l.DestinationIP)
			result := state.SocialIP(mode, ip)
			if !result.Deny && l.Domain == "" {
				return
			}
			if !result.Deny {
				result = state.Check(mode, l.Domain)
			}
			if !result.Deny && result.Target == "" {
				return
			}
			for _, protocol := range []string{"tcp", "udp"} {
				if protocol != l.Protocol && l.Protocol != "tcp_udp" {
					continue
				}
				proto, _ := protocolNumber(protocol)
				for _, chain := range chains {
					n.conn.AddRule(&nftables.Rule{Table: n.table, Chain: chain, Exprs: contentExpressions(l, proto, set)})
				}
			}
		}
		for _, r := range n.routes {
			add(r.lease)
		}
		if extra != nil {
			add(*extra)
		}
	}
	return nil
}
func (n *NFT) refreshContent() error {
	if n == nil || protection.Current() == nil {
		return nil
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if err := n.queueContent(n.usageGrants, nil); err != nil {
		return err
	}
	return n.conn.Flush()
}
func (m *Manager) RefreshContent() error {
	return errors.Join(m.nft.refreshContent(), m.nftIPv6.refreshContent())
}
func (m *Manager) WatchContent(ctx context.Context) {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	var old [3]bool
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			s := protection.Current()
			ready := [3]bool{s.Ready("developer"), s.Ready("gaming"), s.Ready("proxy")}
			if ready != old {
				if err := m.RefreshContent(); err != nil {
					slog.Error("route content refresh failed")
					continue
				}
				old = ready
			}
		}
	}
}
