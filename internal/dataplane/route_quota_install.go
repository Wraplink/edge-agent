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
func installRouteQuota(table *nftables.Table, chain *nftables.Chain, id uuid.UUID, bytes int64, expiresAt time.Time, matches [][]expr.Any) error {
	if table == nil || chain == nil || id == uuid.Nil || bytes <= 0 || bytes > 4*1024*1024 || len(matches) == 0 {
		return fmt.Errorf("invalid route quota installation")
	}
	conn := &nftables.Conn{}
	objects, err := conn.GetObjects(table)
	if err != nil {
		return fmt.Errorf("inspect existing route quota objects: %w", err)
	}
	for _, object := range objects {
		if quota, ok := object.(*nftables.QuotaObj); ok && quota.Name == routeQuotaName(id) {
			return fmt.Errorf("route quota already exists")
		}
	}
	gate, err := queueRouteExpiry(conn, table, id, expiresAt, time.Now())
	if err != nil {
		return err
	}
	rules, err := routeQuotaRules(table, chain, id, matches, gate)
	if err != nil {
		return err
	}
	conn.AddObject(&nftables.QuotaObj{Table: table, Name: routeQuotaName(id), Bytes: uint64(bytes)})
	for _, rule := range rules {
		conn.AddRule(rule)
	}
	if err := conn.Flush(); err != nil {
		return fmt.Errorf("install route quota transaction: %w", err)
	}
	return nil
}
