package dataplane

import (
	"fmt"

	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/uuid"
)

// stopRouteQuota disables admission without removing fallback drops or
// accounting objects. Callers must serialize this with installation and
// persist the returned counters before settlement or object removal.
func stopRouteQuota(table *nftables.Table, id uuid.UUID, reserved uint64, unlimited bool) (upload, download uint64, err error) {
	if table == nil || id == uuid.Nil || reserved == 0 {
		return 0, 0, fmt.Errorf("invalid route quota stop")
	}
	conn := &nftables.Conn{}
	set, err := conn.GetSetByName(table, routeQuotaName(id)+"_expiry")
	if err != nil {
		return 0, 0, fmt.Errorf("read route expiry gate: %w", err)
	}
	elements, err := conn.GetSetElements(set)
	if err != nil {
		return 0, 0, err
	}
	if len(elements) != 0 {
		if err := conn.SetDeleteElements(set, []nftables.SetElement{{Key: binaryutil.BigEndian.PutUint32(1)}}); err != nil {
			return 0, 0, err
		}
		if err := conn.Flush(); err != nil {
			return 0, 0, fmt.Errorf("disable route quota: %w", err)
		}
	}
	for _, reply := range []bool{false, true} {
		name := routeQuotaCounterName(id, reply)
		obj, err := conn.GetObject(&nftables.CounterObj{Table: table, Name: name})
		if err != nil {
			return 0, 0, err
		}
		counter, ok := obj.(*nftables.CounterObj)
		if !ok || counter.Name != name {
			return 0, 0, fmt.Errorf("missing directional route counter")
		}
		if reply {
			download = counter.Bytes
		} else {
			upload = counter.Bytes
		}
	}
	if !unlimited && (upload > reserved || download > reserved-upload) {
		return 0, 0, fmt.Errorf("missing or inconsistent route quota counters")
	}
	return upload, download, nil
}
