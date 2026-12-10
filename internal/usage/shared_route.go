package usage

import (
	"context"
	"errors"
	"net/netip"
	"time"

	"github.com/google/uuid"
)

type RouteAllowance struct {
	ID             uuid.UUID
	SubscriptionID uuid.UUID
	Bytes          int64
	Unlimited      bool
	ExpiresAt      time.Time
}

// ReserveRoute uses a caller-owned durable request ID for safe retries.
func (c Client) ReserveRoute(ctx context.Context, agent string, id, allocation uuid.UUID, ip string, requested int64) (RouteAllowance, error) {
	var out RouteAllowance
	addr, err := netip.ParseAddr(ip)
	if err != nil || addr.Zone() != "" || agent == "" || id == uuid.Nil || allocation == uuid.Nil || requested <= 0 || requested > 4*1024*1024 {
		return out, errors.New("invalid route allowance request")
	}
	err = c.edgeAllowance(ctx, agent, "route", "reserve", map[string]any{"id": id, "allocation_id": allocation, "client_ip": addr.Unmap().String(), "bytes": requested}, 201, &out)
	if err != nil {
		return RouteAllowance{}, err
	}
	if out.ID != id || out.SubscriptionID == uuid.Nil || out.Bytes <= 0 || out.Bytes > requested || !time.Now().Before(out.ExpiresAt) {
		return RouteAllowance{}, errors.New("invalid route allowance response")
	}
	return out, nil
}

func (c Client) ActivateRoute(ctx context.Context, agent string, id uuid.UUID) error {
	if agent == "" || id == uuid.Nil {
		return errors.New("invalid route activation")
	}
	return c.edgeAllowance(ctx, agent, "route", "activate", map[string]any{"id": id}, 204, nil)
}

// SettleRoute must only be called after forwarding has stopped and final
// kernel counters have been durably recorded.
func (c Client) SettleRoute(ctx context.Context, agent string, id uuid.UUID, upload, download int64) error {
	if agent == "" || id == uuid.Nil || upload < 0 || download < 0 {
		return errors.New("invalid route settlement")
	}
	return c.edgeAllowance(ctx, agent, "route", "settle", map[string]any{"id": id, "upload_bytes": upload, "download_bytes": download}, 204, nil)
}

// RouteReconciled confirms that an operator finalized this node's allowance.
func (c Client) RouteReconciled(ctx context.Context, agent string, id uuid.UUID) (bool, error) {
	var receipt struct {
		Reconciled bool `json:"reconciled"`
	}
	err := c.edgeAllowance(ctx, agent, "route", "reconciled", map[string]any{"id": id}, 200, &receipt)
	return receipt.Reconciled, err
}
