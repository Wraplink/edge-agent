package usage

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
)

// NewSNIForwarder binds both directions to the initial subscription and
// reserves from the backend ledger before each write.
func (c Client) NewSNIForwarder(ctx context.Context, outbox *Outbox, agent, ip string) func(io.Writer, []byte, bool) (int, error) {
	var mu sync.Mutex
	var subscription string
	var blocked bool
	return func(dst io.Writer, data []byte, upload bool) (int, error) {
		mu.Lock()
		defer mu.Unlock()
		if blocked {
			return 0, errors.New("SNI accounting unavailable")
		}
		if len(data) == 0 {
			return 0, nil
		}
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		id := uuid.NewString()
		var lease struct {
			ID             string
			SubscriptionID string
			Bytes          int64
			ExpiresAt      time.Time
		}
		if err := c.allowance(ctx, agent, "reserve", map[string]any{"id": id, "client_ip": ip, "bytes": len(data)}, 201, &lease); err != nil {
			return 0, err
		}
		if lease.ID != id || lease.SubscriptionID == "" || lease.Bytes < 1 || lease.Bytes > int64(len(data)) {
			return 0, errors.New("invalid SNI bandwidth allowance")
		}
		checkpoint := sniAllowanceRecord{ID: id, Agent: agent, ExpiresAt: lease.ExpiresAt}
		if err := outbox.saveSNIAllowance(checkpoint); err != nil {
			blocked = true
			return 0, err
		}
		n := 0
		var forwardErr error
		switch {
		case subscription != "" && subscription != lease.SubscriptionID:
			forwardErr = errors.New("SNI subscription changed")
		case !time.Now().Before(lease.ExpiresAt):
			forwardErr = errors.New("SNI bandwidth allowance expired")
		default:
			subscription = lease.SubscriptionID
			forwardErr = c.allowance(ctx, agent, "activate", map[string]any{"id": id}, 204, nil)
			if forwardErr == nil {
				if !time.Now().Before(lease.ExpiresAt) {
					forwardErr = errors.New("SNI bandwidth allowance expired")
				} else {
					if conn, ok := dst.(interface{ SetWriteDeadline(time.Time) error }); ok {
						forwardErr = conn.SetWriteDeadline(lease.ExpiresAt)
						defer conn.SetWriteDeadline(time.Time{})
					}
					if forwardErr == nil {
						checkpoint.Armed = true
						if err := outbox.saveSNIAllowance(checkpoint); err != nil {
							blocked = true
							return 0, err
						}
						if time.Now().Before(lease.ExpiresAt) {
							n, forwardErr = dst.Write(data[:int(lease.Bytes)])
						} else {
							forwardErr = errors.New("SNI bandwidth allowance expired")
						}
					}
					if n < 0 || int64(n) > lease.Bytes {
						return 0, errors.New("invalid SNI write count")
					}
				}
			}
		}
		checkpoint.Confirmed = true
		if upload {
			checkpoint.Upload = n
		} else {
			checkpoint.Download = n
		}
		if err := outbox.saveSNIAllowance(checkpoint); err != nil {
			blocked = true
			return n, err
		}
		if forwardErr == nil && n < len(data) {
			forwardErr = io.ErrShortWrite
		}
		return n, forwardErr
	}
}

func (c Client) allowance(ctx context.Context, agent, operation string, payload any, expected int, target any) error {
	return c.edgeAllowance(ctx, agent, "sni", operation, payload, expected, target)
}

func (c Client) edgeAllowance(ctx context.Context, agent, mode, operation string, payload any, expected int, target any) error {
	base, err := url.Parse(c.URL)
	if err != nil || base.Scheme != "https" || base.Hostname() == "" || base.User != nil || base.Fragment != "" || base.RawQuery != "" || c.AgentToken == "" {
		return errors.New("edge bandwidth requires HTTPS and an agent token")
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	base.Path = strings.TrimRight(base.Path, "/") + "/api/v1/internal/network/" + mode + "-bandwidth/" + operation
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base.String(), bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+c.AgentToken)
	req.Header.Set("X-Network-Agent-ID", agent)
	client := http.Client{Timeout: 5 * time.Second}
	if c.HTTP != nil {
		client.Transport = c.HTTP.Transport
	}
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != expected {
		return &rejectedReport{status: resp.StatusCode, message: "edge bandwidth request rejected"}
	}
	if target == nil {
		return nil
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(target)
}
