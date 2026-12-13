package dataplane

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net"
	"slices"
	"strings"
	"sync"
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

// Inventory immutable handles once per refresh. Deletion never uses this
// snapshot for byte counts. Missing/stale handles cause a retry, never a reset.
type quotaInventory struct {
	rules     map[string][]*nftables.Rule
	sets      map[string]*nftables.Set
	objects   map[string]nftables.Obj
	installed map[uuid.UUID]bool
	settled   chan uuid.UUID
}

func (n *NFT) quotaInventory() (*quotaInventory, error) {
	conn := &nftables.Conn{}
	rules, err := n.rulesInChain(n.quotaChain)
	if err != nil {
		return nil, err
	}
	sets, err := conn.GetSets(n.table)
	if err != nil {
		return nil, err
	}
	objects, err := conn.GetObjects(n.table)
	if err != nil {
		return nil, err
	}
	idx := &quotaInventory{map[string][]*nftables.Rule{}, map[string]*nftables.Set{}, map[string]nftables.Obj{}, map[uuid.UUID]bool{}, nil}
	for _, r := range rules {
		name := strings.TrimSuffix(string(r.UserData), "_drop")
		idx.rules[name] = append(idx.rules[name], r)
	}
	for _, set := range sets {
		idx.sets[set.Name] = set
	}
	for _, object := range objects {
		switch o := object.(type) {
		case *nftables.QuotaObj:
			idx.objects[o.Name] = o
		case *nftables.CounterObj:
			idx.objects[o.Name] = o
		}
	}
	return idx, nil
}

// Close gates in small batches to bound netlink acknowledgement buffers.
// stopRouteQuota still verifies each gate before sampling live counters.
func (idx *quotaInventory) closeGates(ids []uuid.UUID) error {
	for len(ids) > 0 {
		conn := &nftables.Conn{}
		batch := min(len(ids), 16)
		for _, id := range ids[:batch] {
			if set := idx.sets[routeQuotaName(id)+"_expiry"]; set != nil {
				conn.FlushSet(set)
			}
		}
		if err := conn.Flush(); err != nil {
			return err
		}
		ids = ids[batch:]
	}
	return nil
}

func (n *NFT) deleteQuotaObjects(idx *quotaInventory, ids ...uuid.UUID) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if idx == nil {
		var err error
		idx, err = n.quotaInventory()
		if err != nil {
			return err
		}
	}
	conn := &nftables.Conn{}
	for _, id := range ids {
		name := routeQuotaName(id)
		for _, r := range idx.rules[name] {
			if err := conn.DelRule(r); err != nil {
				return err
			}
		}
		if set := idx.sets[name+"_expiry"]; set != nil {
			conn.DelSet(set)
		}
		for _, key := range []string{name, routeQuotaCounterName(id, false), routeQuotaCounterName(id, true)} {
			if obj := idx.objects[key]; obj != nil {
				conn.DeleteObject(obj)
			}
		}
	}
	return conn.Flush()
}

func (m *Manager) RefreshRouteQuota(ctx context.Context, api usage.Client, outbox *usage.Outbox, agent, boot string) error {
	m.quotaRefresh.Lock()
	defer m.quotaRefresh.Unlock()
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
	// Never hold the access/revocation lock across backend round trips.
	n.mu.Lock()
	if n.quotaChain == nil {
		n.mu.Unlock()
		return errors.New("route quota guards unavailable")
	}
	previous := make(map[string][]usage.RouteAllowanceRecord)
	for _, r := range records {
		if n.quotaAddresses[r.Address] {
			previous[r.ClientIP] = append(previous[r.ClientIP], r)
		}
	}
	grants := make(map[string]client.AccessGrant)
	var leases []client.Lease
	if n.accessConfigured && n.accessEnforced {
		for _, g := range n.usageGrants {
			grants[g.ClientIP] = g
			if _, ok := previous[g.ClientIP]; !ok {
				previous[g.ClientIP] = nil
			}
		}
		for _, state := range n.routes {
			if n.quotaAddresses[state.lease.Address] {
				leases = append(leases, state.lease)
			}
		}
	}
	var idx *quotaInventory
	var err error
	if len(previous) > 0 {
		idx, err = n.quotaInventory()
	}
	n.mu.Unlock()
	if err != nil {
		return err
	}
	if idx == nil {
		return ctx.Err()
	}
	idx.settled = make(chan uuid.UUID, len(records))
	// Preserve per-client settlement order. Bound simultaneous HTTP requests.
	var wg sync.WaitGroup
	var result error
	var resultMu sync.Mutex
	slots := make(chan struct{}, 8)
	clients := make([]string, 0, len(previous))
	for ip := range previous {
		clients = append(clients, ip)
	}
	for i, ip := range clients {
		if i%cap(slots) == 0 {
			var ids []uuid.UUID
			for _, key := range clients[i:min(i+cap(slots), len(clients))] {
				for _, r := range previous[key] {
					if r.Armed && !r.Final && r.BootID == boot {
						ids = append(ids, r.ID)
					}
				}
			}
			if err := idx.closeGates(ids); err != nil {
				wg.Wait()
				return err
			}
		}
		pending := previous[ip]
		if ctx.Err() != nil {
			break
		}
		slots <- struct{}{}
		wg.Go(func() {
			defer func() { <-slots }()
			var problem error
			for _, r := range pending {
				problem = errors.Join(problem, n.settleRouteQuota(ctx, api, outbox, agent, boot, r, idx))
			}
			if g, ok := grants[ip]; ok && problem == nil {
				for _, l := range leases {
					if problem = n.startIndexedQuota(ctx, api, outbox, agent, boot, l, g, idx); problem != nil {
						break
					}
				}
			}
			if problem != nil {
				resultMu.Lock()
				result = errors.Join(result, problem)
				resultMu.Unlock()
			}
		})
	}
	wg.Wait()
	// Delete only acknowledged settlements. A failed batch retains every
	// journal entry for idempotent retry against a fresh inventory.
	close(idx.settled)
	for len(idx.settled) > 0 {
		var ids []uuid.UUID
		for len(ids) < 8 && len(idx.settled) > 0 {
			ids = append(ids, <-idx.settled)
		}
		if err := n.deleteQuotaObjects(idx, ids...); err != nil {
			result = errors.Join(result, err)
			continue
		}
		for _, id := range ids {
			result = errors.Join(result, outbox.RemoveRouteAllowance(id))
		}
	}
	return errors.Join(result, ctx.Err())
}

func (n *NFT) finishRouteQuota(ctx context.Context, api usage.Client, outbox *usage.Outbox, agent, boot string, record usage.RouteAllowanceRecord) error {
	return n.settleRouteQuota(ctx, api, outbox, agent, boot, record, nil)
}
func (n *NFT) settleRouteQuota(ctx context.Context, api usage.Client, outbox *usage.Outbox, agent, boot string, record usage.RouteAllowanceRecord, idx *quotaInventory) error {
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
	if idx != nil {
		idx.settled <- record.ID
		return nil
	}
	if err := n.deleteQuotaObjects(nil, record.ID); err != nil {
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
	if err := n.deleteQuotaObjects(nil, id); err != nil {
		return err
	}
	return outbox.RemoveRouteAllowance(id)
}

func (n *NFT) startRouteQuota(ctx context.Context, api usage.Client, outbox *usage.Outbox, agent, boot string, lease client.Lease, grant client.AccessGrant) error {
	return n.startIndexedQuota(ctx, api, outbox, agent, boot, lease, grant, nil)
}
func (n *NFT) startIndexedQuota(ctx context.Context, api usage.Client, outbox *usage.Outbox, agent, boot string, lease client.Lease, grant client.AccessGrant, idx *quotaInventory) error {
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
	n.mu.Lock()
	defer n.mu.Unlock()
	state := n.routes[lease.ID]
	if !n.accessConfigured || !n.accessEnforced || state == nil || state.lease != lease || !slices.ContainsFunc(n.usageGrants, func(g client.AccessGrant) bool {
		return g.ClientIP == grant.ClientIP && g.SubscriptionID == grant.SubscriptionID && g.EntitlementID == grant.EntitlementID && !g.ExpiresAt.Before(grant.ExpiresAt)
	}) {
		record.Final = true
		return errors.Join(errors.New("route authorization changed during reservation"), outbox.SaveRouteAllowance(record))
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
	return installIndexedQuota(n.table, n.quotaChain, allowance.ID, allowance.Bytes, expires, matches, replies, allowance.Unlimited, idx)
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
