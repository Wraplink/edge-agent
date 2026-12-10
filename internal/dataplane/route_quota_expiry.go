package dataplane

import (
	"fmt"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"github.com/google/uuid"
)

// queueRouteExpiry stages a one-element timed set in the caller's netlink
// transaction. The gate becomes false in the kernel without agent activity.
// The caller must not refresh an existing reservation's expiry set.
func queueRouteExpiry(conn *nftables.Conn, table *nftables.Table, id uuid.UUID, expiresAt, now time.Time) ([]expr.Any, error) {
	if conn == nil || table == nil || id == uuid.Nil || !expiresAt.After(now) {
		return nil, fmt.Errorf("invalid route quota expiry")
	}
	ttl := expiresAt.Sub(now).Truncate(time.Millisecond)
	if ttl <= 0 || ttl > time.Minute {
		return nil, fmt.Errorf("route quota expiry outside allowed window")
	}
	key := binaryutil.BigEndian.PutUint32(1)
	set := &nftables.Set{
		Table:      table,
		Name:       routeQuotaName(id) + "_expiry",
		KeyType:    nftables.TypeInteger,
		HasTimeout: true,
	}
	if err := conn.AddSet(set, []nftables.SetElement{{Key: key, Timeout: ttl}}); err != nil {
		return nil, fmt.Errorf("stage route quota expiry: %w", err)
	}
	return []expr.Any{
		&expr.Immediate{Register: 1, Data: key},
		&expr.Lookup{SourceRegister: 1, SetName: set.Name, SetID: set.ID},
	}, nil
}
