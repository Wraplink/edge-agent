package dataplane

import (
	"fmt"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/google/uuid"
)

// installRouteQuota installs a fresh reservation in a dedicated enforcement
// chain. Callers must serialize lifecycle operations and verify that the
// reservation has been activated and durably recorded before installation.
// An existing object is never intentionally reset or renewed.
func installRouteQuota(table *nftables.Table, chain *nftables.Chain, id uuid.UUID, bytes int64, expiresAt time.Time, matches [][]expr.Any, replies []bool, unlimited bool) error {
	return installIndexedQuota(table, chain, id, bytes, expiresAt, matches, replies, unlimited, nil)
}
func installIndexedQuota(table *nftables.Table, chain *nftables.Chain, id uuid.UUID, bytes int64, expiresAt time.Time, matches [][]expr.Any, replies []bool, unlimited bool, idx *quotaInventory) error {
	if table == nil || chain == nil || id == uuid.Nil || bytes <= 0 || bytes > 4*1024*1024 || len(matches) == 0 {
		return fmt.Errorf("invalid route quota installation")
	}
	conn := &nftables.Conn{}
	if idx == nil {
		objects, err := conn.GetObjects(table)
		if err != nil {
			return err
		}
		for _, object := range objects {
			switch o := object.(type) {
			case *nftables.CounterObj:
				if o.Name == routeQuotaCounterName(id, false) || o.Name == routeQuotaCounterName(id, true) {
					return fmt.Errorf("route counter already exists")
				}
			case *nftables.QuotaObj:
				if o.Name == routeQuotaName(id) {
					return fmt.Errorf("route quota already exists")
				}
			}
		}
	} else {
		name := routeQuotaName(id)
		if idx.objects[name] != nil || idx.objects[routeQuotaCounterName(id, false)] != nil || idx.objects[routeQuotaCounterName(id, true)] != nil || idx.sets[name+"_expiry"] != nil || idx.installed[id] {
			return fmt.Errorf("route quota already exists")
		}
		idx.installed[id] = true
	}
	gate, err := queueRouteExpiry(conn, table, id, expiresAt, time.Now())
	if err != nil {
		return err
	}
	rules, err := routeQuotaRules(table, chain, id, matches, replies, gate, unlimited)
	if err != nil {
		return err
	}
	if !unlimited {
		conn.AddObject(&nftables.QuotaObj{Table: table, Name: routeQuotaName(id), Bytes: uint64(bytes)})
	}
	for _, reply := range []bool{false, true} {
		conn.AddObject(&nftables.CounterObj{Table: table, Name: routeQuotaCounterName(id, reply)})
	}
	for i := len(rules) - 1; i >= 0; i-- {
		conn.InsertRule(rules[i])
	}
	if err := conn.Flush(); err != nil {
		return fmt.Errorf("install route quota transaction: %w", err)
	}
	return nil
}
