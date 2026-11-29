package dataplane

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"github.com/google/uuid"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"

	"github.com/wraplink/edge-agent/internal/client"
	"github.com/wraplink/edge-agent/internal/usage"
)

const usageCounterPrefix = "wlru_"

type routeUsageRule struct {
	key   string
	grant client.AccessGrant
	reply bool
	match []expr.Any
}

func (n *NFT) desiredUsageRules(now time.Time) (map[string]routeUsageRule, error) {
	desired := make(map[string]routeUsageRule)
	for _, state := range n.routes {
		lease := state.lease
		protocols := []string{lease.Protocol}
		if lease.Protocol == "tcp_udp" {
			protocols = []string{"tcp", "udp"}
		}
		for _, grant := range n.usageGrants {
			if !grant.ExpiresAt.After(now) {
				continue
			}
			id, err := uuid.Parse(grant.EntitlementID)
			if err != nil || id == uuid.Nil || id.String() != grant.EntitlementID {
				return nil, fmt.Errorf("invalid entitlement ID in Full Route usage grant")
			}
			for _, protocol := range protocols {
				for _, reply := range []bool{false, true} {
					key := fmt.Sprintf("%s/%s/%s/%s/%s/%d/%d/%t", grant.ClientIP, grant.EntitlementID,
						lease.Address, lease.DestinationIP, protocol, lease.DestinationPortStart, lease.DestinationPortEnd, reply)
					hash := sha256.Sum256([]byte(key))
					spec := routeUsageRule{key: hex.EncodeToString(hash[:16]), grant: grant, reply: reply,
						match: n.routeUsageMatch(lease, grant.ClientIP, protocol, reply)}
					desired[spec.key] = spec
				}
			}
		}
	}
	return desired, nil
}

func (n *NFT) routeUsageMatch(lease client.Lease, clientIP, protocol string, reply bool) []expr.Any {
	src, dst := net.ParseIP(clientIP).To4(), net.ParseIP(lease.DestinationIP).To4()
	direction, clientOffset := byte(0), uint32(12)
	if reply {
		src, dst = dst, src
		direction, clientOffset = 1, 16
	}
	proto, _ := protocolNumber(protocol)              // Lease validation already checked this protocol.
	dnat := binaryutil.NativeEndian.PutUint32(1 << 5) // IPS_DST_NAT
	match := []expr.Any{
		&expr.Ct{Key: expr.CtKeyDIRECTION, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{direction}},
		&expr.Ct{Key: expr.CtKeySTATUS, Register: 1},
		&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 4, Mask: dnat, Xor: make([]byte, 4)},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: dnat},
		&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{proto}},
		&expr.Ct{Key: expr.CtKeyDST, Register: 1, Direction: 0},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: net.ParseIP(lease.Address).To4()},
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: 12, Len: 4},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: src},
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: 16, Len: 4},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: dst},
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: clientOffset, Len: 4},
		&expr.Lookup{SourceRegister: 1, SetName: n.entitledSet.Name, SetID: n.entitledSet.ID},
	}
	if start, end := destinationPortRange(lease); start != 0 {
		match = append(match,
			&expr.Ct{Key: expr.CtKeyPROTODST, Register: 1, Direction: 0},
			&expr.Cmp{Op: expr.CmpOpGte, Register: 1, Data: binaryutil.BigEndian.PutUint16(start)},
			&expr.Cmp{Op: expr.CmpOpLte, Register: 1, Data: binaryutil.BigEndian.PutUint16(end)},
		)
	}
	return match
}

func usageCounterName(spec routeUsageRule, now time.Time) string {
	direction := "upload"
	if spec.reply {
		direction = "download"
	}
	ip := hex.EncodeToString(net.ParseIP(spec.grant.ClientIP).To4())
	return fmt.Sprintf("%s%s_%s_%s_%s_%d_%s", usageCounterPrefix, spec.key, ip,
		spec.grant.EntitlementID, direction, now.UnixNano(), uuid.NewString())
}

func decodeUsageCounter(object *nftables.CounterObj, retired bool) (usage.RouteCounter, error) {
	parts := strings.Split(strings.TrimPrefix(object.Name, usageCounterPrefix), "_")
	if len(parts) != 6 {
		return usage.RouteCounter{}, fmt.Errorf("invalid route usage counter %q", object.Name)
	}
	ip, ipErr := hex.DecodeString(parts[1])
	started, timeErr := strconv.ParseInt(parts[4], 10, 64)
	if ipErr != nil || len(ip) != 4 || timeErr != nil || started <= 0 {
		return usage.RouteCounter{}, fmt.Errorf("invalid route usage counter %q", object.Name)
	}
	return usage.RouteCounter{Key: object.Name, ClientIP: net.IP(ip).String(), EntitlementID: parts[2],
		Direction: parts[3], Bytes: object.Bytes, StartedAt: time.Unix(0, started).UTC(), Retired: retired}, nil
}

// Detach stale ownership rules before their IP can be admitted under a
// different entitlement. The same netlink batch replaces the allowed set.
func (n *NFT) detachReassignedUsageRules(grants []client.AccessGrant, enforced bool) error {
	owners := make(map[string]string)
	if enforced {
		for _, grant := range grants {
			owners[grant.ClientIP] = grant.EntitlementID
		}
	}
	rules, err := n.routeUsageRules()
	if err != nil {
		return fmt.Errorf("inspect Full Route accounting ownership: %w", err)
	}
	var detach []*nftables.Rule
	for _, rule := range rules {
		name := string(rule.UserData)
		if !strings.HasPrefix(name, usageCounterPrefix) {
			continue
		}
		counter, err := decodeUsageCounter(&nftables.CounterObj{Name: name}, false)
		if err != nil {
			return err
		}
		if owners[counter.ClientIP] != counter.EntitlementID {
			if rule.Handle == 0 {
				return fmt.Errorf("missing kernel handle for route usage rule %q", name)
			}
			detach = append(detach, rule)
		}
	}
	for _, rule := range detach {
		if err := n.conn.DelRule(rule); err != nil {
			return err
		}
	}
	return nil
}

// SampleRouteUsage reconciles the dedicated accounting chain and commits a
// snapshot before deleting detached counter objects. Its mutex also covers
// changes to route and entitlement rules.
func (n *NFT) SampleRouteUsage(ctx context.Context, outbox *usage.Outbox, agentID string) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if !n.accessConfigured {
		return nil
	}
	conn := &nftables.Conn{}
	rules, err := n.routeUsageRules()
	if err != nil {
		return fmt.Errorf("read route accounting rules: %w", err)
	}
	desired, err := n.desiredUsageRules(time.Now().UTC())
	if err != nil {
		return err
	}
	live := make(map[string]bool)
	for _, rule := range rules {
		name := string(rule.UserData)
		if !strings.HasPrefix(name, usageCounterPrefix) {
			return fmt.Errorf("unexpected rule in dedicated Full Route accounting chain")
		}
		key, _, _ := strings.Cut(strings.TrimPrefix(name, usageCounterPrefix), "_")
		if _, ok := desired[key]; ok {
			delete(desired, key)
			live[name] = true
		} else if err := conn.DelRule(rule); err != nil {
			return err
		}
	}
	// Sample retained and newly detached counters before starting new ones.
	if err := conn.Flush(); err != nil {
		return fmt.Errorf("detach stale route counters: %w", err)
	}
	objects, err := conn.GetObjects(n.table)
	if err != nil {
		return fmt.Errorf("read route counter values: %w", err)
	}
	var sample []usage.RouteCounter
	var retired []*nftables.CounterObj
	for _, object := range objects {
		counter, ok := object.(*nftables.CounterObj)
		if !ok || !strings.HasPrefix(counter.Name, usageCounterPrefix) {
			continue
		}
		value, err := decodeUsageCounter(counter, !live[counter.Name])
		if err != nil {
			return err
		}
		sample = append(sample, value)
		if value.Retired {
			retired = append(retired, counter)
		}
	}
	now := time.Now().UTC()
	if _, err := usage.NewRouteSampler().SampleAndQueue(now, sample, outbox, agentID); err != nil {
		return err
	}
	for _, counter := range retired {
		conn.DeleteObject(counter)
	}
	installedAt := time.Now().UTC()
	for _, spec := range desired {
		name := usageCounterName(spec, installedAt)
		conn.AddObject(&nftables.CounterObj{Table: n.table, Name: name})
		match := append(spec.match, &expr.Objref{Type: int(nftables.ObjTypeCounter), Name: name},
			&expr.Verdict{Kind: expr.VerdictReturn})
		conn.AddRule(&nftables.Rule{Table: n.table, Chain: n.routeAccounting, Exprs: match, UserData: []byte(name)})
	}
	if err := conn.Flush(); err != nil {
		return fmt.Errorf("install route counters: %w", err)
	}
	return nil
}

// Read rule identity without decoding expressions. nftables v0.3.0 expects
// a 32-bit conntrack tuple direction when the kernel dumps it as one byte.
func (n *NFT) routeUsageRules() ([]*nftables.Rule, error) {
	conn, err := netlink.Dial(unix.NETLINK_NETFILTER, nil)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	attrs, err := netlink.MarshalAttributes([]netlink.Attribute{
		{Type: unix.NFTA_RULE_TABLE, Data: []byte(n.table.Name + "\x00")},
		{Type: unix.NFTA_RULE_CHAIN, Data: []byte(n.routeAccounting.Name + "\x00")},
	})
	if err != nil {
		return nil, err
	}
	replies, err := conn.Execute(netlink.Message{
		Header: netlink.Header{Type: (unix.NFNL_SUBSYS_NFTABLES << 8) | unix.NFT_MSG_GETRULE, Flags: netlink.Request | netlink.Dump},
		Data:   append([]byte{byte(n.table.Family), 0, 0, 0}, attrs...),
	})
	if err != nil {
		return nil, err
	}
	var rules []*nftables.Rule
	for _, reply := range replies {
		if len(reply.Data) < 4 {
			return nil, fmt.Errorf("truncated nftables rule")
		}
		decoder, err := netlink.NewAttributeDecoder(reply.Data[4:])
		if err != nil {
			return nil, err
		}
		decoder.ByteOrder = binary.BigEndian
		rule := &nftables.Rule{Table: n.table, Chain: n.routeAccounting}
		var tableName, chainName string
		for decoder.Next() {
			switch decoder.Type() {
			case unix.NFTA_RULE_TABLE:
				tableName = decoder.String()
			case unix.NFTA_RULE_CHAIN:
				chainName = decoder.String()
			case unix.NFTA_RULE_HANDLE:
				rule.Handle = decoder.Uint64()
			case unix.NFTA_RULE_USERDATA:
				rule.UserData = decoder.Bytes()
			}
		}
		if err := decoder.Err(); err != nil {
			return nil, err
		}
		if tableName == n.table.Name && chainName == n.routeAccounting.Name {
			rules = append(rules, rule)
		}
	}
	return rules, nil
}
