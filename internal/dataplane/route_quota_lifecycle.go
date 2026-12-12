package dataplane

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net"
	"strings"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"github.com/google/uuid"

	"github.com/wraplink/edge-agent/internal/client"
	"github.com/wraplink/edge-agent/internal/usage"
)

const strictRouteChain = "route_quota"

// routeQuotaDrop guards original destinations even when no allowance exists
// or a lease has been removed while conntrack entries still exist.
func routeQuotaDrop(address []byte) []expr.Any {
	dnat := binaryutil.NativeEndian.PutUint32(1 << 5)
	return []expr.Any{
		&expr.Ct{Key: expr.CtKeySTATUS, Register: 1},
		&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 4, Mask: dnat, Xor: make([]byte, 4)},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: dnat},
		&expr.Ct{Key: expr.CtKeyDST, Register: 1, Direction: 0},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: address},
		&expr.Verdict{Kind: expr.VerdictDrop},
	}
}

// EnableRouteQuota installs default drops before any strict-mode forwarding.
// The address inventory must include all previously owned, undrained routes.
func (m *Manager) EnableRouteQuota(addresses []string) error {
	for _, table := range []*NFT{m.nft, m.nftIPv6} {
		if table == nil {
			continue
		}
		if err := table.enableRouteQuota(addresses); err != nil {
			return err
		}
	}
	return nil
}

func (n *NFT) enableRouteQuota(addresses []string) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.localOutputEnabled || n.usageEnabled {
		return errors.New("strict route quota requires local OUTPUT and legacy route usage disabled")
	}
	protected := make(map[string]bool)
	for _, value := range addresses {
		ip := net.ParseIP(value)
		if ip == nil {
			return fmt.Errorf("invalid quota route address %q", value)
		}
		if (ip.To4() != nil) == (n.table.Family == nftables.TableFamilyIPv4) {
			protected[ip.String()] = true
		}
	}
	conn := &nftables.Conn{}
	priority := nftables.ChainPriorityRef(*nftables.ChainPriorityFilter - 1)
	// Keep retired addresses guarded across process restarts. Old conntrack
	// entries can still carry DNAT to an address no longer in inventory.
	chains, err := conn.ListChainsOfTableFamily(n.table.Family)
	if err != nil {
		return err
	}
	for _, existing := range chains {
		if existing.Table.Name != n.table.Name || existing.Name != strictRouteChain {
			continue
		}
		rules, err := n.rulesInChain(existing)
		if err != nil {
			return err
		}
		for _, rule := range rules {
			address, ok := strings.CutPrefix(string(rule.UserData), "wlquota_guard:")
			if ok && net.ParseIP(address) != nil {
				protected[address] = true
			}
		}
	}
	var forward *nftables.Chain
	for _, target := range []struct {
		name string
		hook *nftables.ChainHook
	}{
		{strictRouteChain, nftables.ChainHookForward},
		{strictRouteChain + "_output", nftables.ChainHookOutput},
		{strictRouteChain + "_input", nftables.ChainHookInput},
	} {
		chain := conn.AddChain(&nftables.Chain{Table: n.table, Name: target.name, Type: nftables.ChainTypeFilter, Hooknum: target.hook, Priority: priority})
		// On restart freeze old admissions in the same batch. Their named
		// counters remain available for the durable reservation journal.
		conn.FlushChain(chain)
		for address := range protected {
			conn.AddRule(&nftables.Rule{Table: n.table, Chain: chain, Exprs: routeQuotaDrop(addressBytes(net.ParseIP(address))), UserData: []byte("wlquota_guard:" + address)})
		}
		if target.name == strictRouteChain {
			forward = chain
		}
	}
	if err := conn.Flush(); err != nil {
		return fmt.Errorf("install fail-closed route quota guards: %w", err)
	}
	n.quotaChain = forward
	n.quotaAddresses = protected
	return nil
}

func (n *NFT) detachQuotaRules(conn *nftables.Conn, id string) error {
	rules, err := n.rulesInChain(n.quotaChain)
	if err != nil {
		return err
	}
	for _, rule := range rules {
		tag := string(rule.UserData)
		if strings.HasPrefix(tag, "wlquota_") && !strings.HasPrefix(tag, "wlquota_guard:") && (id == "" || tag == id || tag == id+"_drop") {
			if err := conn.DelRule(rule); err != nil {
				return err
			}
		}
	}
	return nil
}

func (n *NFT) deleteQuotaObjects(id uuid.UUID) error {
	conn := &nftables.Conn{}
	name := routeQuotaName(id)
	if err := n.detachQuotaRules(conn, name); err != nil {
		return err
	}
	sets, err := conn.GetSets(n.table)
	if err != nil {
		return err
	}
	for _, set := range sets {
		if set.Name == name+"_expiry" {
			conn.DelSet(set)
		}
	}
	objects, err := conn.GetObjects(n.table)
	if err != nil {
		return err
	}
	for _, object := range objects {
		switch o := object.(type) {
		case *nftables.QuotaObj:
			if o.Name == name {
				conn.DeleteObject(o)
			}
		case *nftables.CounterObj:
			if o.Name == routeQuotaCounterName(id, false) || o.Name == routeQuotaCounterName(id, true) {
				conn.DeleteObject(o)
			}
		}
	}
	return conn.Flush()
}

func (m *Manager) RefreshRouteQuota(ctx context.Context, api usage.Client, outbox *usage.Outbox, agent, boot string) error {
	records, err := outbox.RouteAllowances()
	if err != nil {
		return err
	}
	var result error
	for _, table := range []*NFT{m.nft, m.nftIPv6} {
		if table == nil {
			continue
		}
		result = errors.Join(result, table.refreshRouteQuota(ctx, api, outbox, agent, boot, records))
	}
	return result
}

func (n *NFT) refreshRouteQuota(ctx context.Context, api usage.Client, outbox *usage.Outbox, agent, boot string, records []usage.RouteAllowanceRecord) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.quotaChain == nil {
		return errors.New("route quota guards unavailable")
	}
	var result error
	blocked := make(map[string]bool)
	for _, record := range records {
		if !n.quotaAddresses[record.Address] {
			continue
		}
		if err := n.finishRouteQuota(ctx, api, outbox, agent, boot, record); err != nil {
			result = errors.Join(result, err)
			blocked[record.ClientIP] = true
		}
	}
	if !n.accessConfigured || !n.accessEnforced {
		return result
	}
	for _, state := range n.routes {
		lease := state.lease
		if !n.quotaAddresses[lease.Address] {
			continue
		}
		for _, grant := range n.usageGrants {
			if blocked[grant.ClientIP] {
				continue
			}
			if err := n.startRouteQuota(ctx, api, outbox, agent, boot, lease, grant); err != nil {
				result = errors.Join(result, err)
				blocked[grant.ClientIP] = true
			}
		}
	}
	return result
}

func (n *NFT) finishRouteQuota(ctx context.Context, api usage.Client, outbox *usage.Outbox, agent, boot string, record usage.RouteAllowanceRecord) error {
	if !record.Final && !record.Armed {
		// The journal is armed before the install call, so this state
		// proves no permission was ever installed, even across a reboot.
		record.Final = true
		if err := outbox.SaveRouteAllowance(record); err != nil {
			return err
		}
	}
	if !record.Final {
		if record.BootID != boot {
			return n.recoverReconciledRoute(ctx, api, outbox, agent, record.ID, errors.New("kernel boot changed"))
		}
		up, down, err := stopRouteQuota(n.table, record.ID, uint64(record.Bytes), record.Unlimited)
		if err != nil {
			return n.recoverReconciledRoute(ctx, api, outbox, agent, record.ID, err)
		}
		if up > math.MaxInt64 || down > math.MaxInt64-up {
			return errors.New("route counter overflow")
		}
		record.Final, record.Upload, record.Download = true, int64(up), int64(down)
		if err := outbox.SaveRouteAllowance(record); err != nil {
			return err
		}
	}
	if err := api.SettleRoute(ctx, agent, record.ID, record.Upload, record.Download); err != nil {
		return err
	}
	if record.Upload > 0 || record.Download > 0 {
		slog.Info("edge accounting sync", "agent", agent, "source", "edge-route", "submitted", 1, "uploaded_bytes", record.Upload, "downloaded_bytes", record.Download)
	}
	if err := n.deleteQuotaObjects(record.ID); err != nil {
		return err
	}
	return outbox.RemoveRouteAllowance(record.ID)
}

// A missing counter cannot establish the settled byte count. Resume service
// only after the backend confirms a final, audited settlement for this node.
func (n *NFT) recoverReconciledRoute(ctx context.Context, api usage.Client, outbox *usage.Outbox, agent string, id uuid.UUID, cause error) error {
	reconciled, err := api.RouteReconciled(ctx, agent, id)
	if err != nil || !reconciled {
		return fmt.Errorf("route allowance %s requires reconciliation: %w", id, errors.Join(cause, err))
	}
	if err := n.deleteQuotaObjects(id); err != nil {
		return err
	}
	return outbox.RemoveRouteAllowance(id)
}

func (n *NFT) startRouteQuota(ctx context.Context, api usage.Client, outbox *usage.Outbox, agent, boot string, lease client.Lease, grant client.AccessGrant) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !grant.ExpiresAt.After(time.Now()) {
		return nil
	}
	allocation, err := uuid.Parse(lease.ID)
	if err != nil {
		return err
	}
	allowance, err := api.ReserveRoute(ctx, agent, uuid.New(), allocation, grant.ClientIP, 4*1024*1024)
	if err != nil {
		return err
	}
	// Reject an ownership handover observed by the backend but not yet by
	// this agent. The unused pending reservation expires without charging.
	if allowance.SubscriptionID.String() != grant.SubscriptionID {
		return errors.New("route entitlement changed")
	}
	record := usage.RouteAllowanceRecord{RouteAllowance: allowance, BootID: boot, Address: lease.Address, ClientIP: grant.ClientIP}
	if err := outbox.SaveRouteAllowance(record); err != nil {
		return err
	}
	if err := api.ActivateRoute(ctx, agent, allowance.ID); err != nil {
		record.Final = true
		return errors.Join(err, outbox.SaveRouteAllowance(record))
	}
	expires := allowance.ExpiresAt
	if grant.ExpiresAt.Before(expires) {
		expires = grant.ExpiresAt
	}
	if time.Until(expires) < time.Second {
		record.Final = true
		return outbox.SaveRouteAllowance(record)
	}
	record.Armed = true
	if err := outbox.SaveRouteAllowance(record); err != nil {
		return err
	}

	protocols := []string{lease.Protocol}
	if lease.Protocol == "tcp_udp" {
		protocols = []string{"tcp", "udp"}
	}
	var matches [][]expr.Any
	var replies []bool
	for _, protocol := range protocols {
		for _, reply := range []bool{false, true} {
			matches = append(matches, n.routeUsageMatch(lease, grant.ClientIP, protocol, reply))
			replies = append(replies, reply)
		}
	}
	// If kernel installation fails or its acknowledgement is lost, retain
	// the journal and recover counters rather than assuming zero traffic.
	return installRouteQuota(n.table, n.quotaChain, allowance.ID, allowance.Bytes, expires, matches, replies, allowance.Unlimited)
}

func sameQuotaOwners(previous, next []client.AccessGrant, enforced bool) bool {
	if !enforced {
		return len(previous) == 0
	}
	if len(previous) != len(next) {
		return false
	}
	owners := make(map[string]client.AccessGrant, len(previous))
	for _, grant := range previous {
		owners[grant.ClientIP] = grant
	}
	for _, grant := range next {
		old, ok := owners[grant.ClientIP]
		if !ok || old.EntitlementID != grant.EntitlementID || old.SubscriptionID != grant.SubscriptionID || grant.ExpiresAt.Before(old.ExpiresAt) {
			return false
		}
	}
	return true
}

func (n *NFT) freezeQuotaRules() error {
	if n.quotaChain == nil {
		return nil
	}
	conn := &nftables.Conn{}
	if err := n.detachQuotaRules(conn, ""); err != nil {
		return err
	}
	return conn.Flush()
}
