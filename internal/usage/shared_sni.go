package usage

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
)

// Reuse one activated allowance across both directions for at most a second.
// The journal is armed before every write and disarmed only after persisting
// its exact result. A crash during a write still requires audited recovery.
const sniChunk = 256 << 10

func (c Client) NewSNIForwarder(ctx context.Context, outbox *Outbox, agent, ip, subscription string) (func(io.Writer, []byte, bool) (int, error), func()) {
	var mu sync.Mutex
	var record sniAllowanceRecord
	var remaining int
	var deadline time.Time
	var timer *time.Timer
	var blocked error
	save := func() error {
		if err := outbox.saveSNIAllowance(record); err != nil {
			blocked = err
			return err
		}
		return nil
	}
	finish := func() error {
		if blocked != nil || record.ID == "" {
			return blocked
		}
		if timer != nil {
			timer.Stop()
		}
		record.Confirmed = true
		if err := save(); err != nil {
			return err
		}
		record = sniAllowanceRecord{}
		remaining = 0
		return nil
	}
	closeChunk := func() {
		mu.Lock()
		defer mu.Unlock()
		if err := finish(); err != nil {
			slog.Error("SNI checkpoint failed", "agent", agent)
		}
	}
	reserve := func() error {
		id := uuid.NewString()
		var lease struct {
			ID, SubscriptionID string
			Bytes              int64
			ExpiresAt          time.Time
		}
		if err := c.allowance(ctx, agent, "reserve", map[string]any{"id": id, "client_ip": ip, "bytes": sniChunk}, 201, &lease); err != nil {
			return err
		}
		if lease.ID != id || lease.SubscriptionID == "" || lease.Bytes < 1 || lease.Bytes > sniChunk || lease.ExpiresAt.IsZero() {
			return errors.New("invalid SNI bandwidth allowance")
		}
		record = sniAllowanceRecord{ID: id, Agent: agent, ExpiresAt: lease.ExpiresAt}
		if err := save(); err != nil {
			return err
		}
		if subscription != lease.SubscriptionID {
			return errors.New("SNI subscription changed")
		}
		if err := c.allowance(ctx, agent, "activate", map[string]any{"id": id}, 204, nil); err != nil {
			return err
		}
		remaining = int(lease.Bytes)
		deadline = time.Now().Add(time.Second)
		if lease.ExpiresAt.Before(deadline) {
			deadline = lease.ExpiresAt
		}
		timer = time.AfterFunc(time.Until(deadline), func() {
			mu.Lock()
			defer mu.Unlock()
			if record.ID == id && finish() != nil {
				slog.Error("SNI checkpoint failed", "agent", agent)
			}
		})
		return nil
	}
	forward := func(dst io.Writer, data []byte, upload bool) (int, error) {
		mu.Lock()
		defer mu.Unlock()
		written := 0
		for len(data) > 0 {
			if blocked != nil {
				return written, blocked
			}
			if err := ctx.Err(); err != nil {
				return written, err
			}
			if !time.Now().Before(deadline) || remaining == 0 {
				if err := finish(); err != nil {
					return written, err
				}
				if err := reserve(); err != nil {
					return written, errors.Join(err, finish())
				}
			}
			if conn, ok := dst.(interface{ SetWriteDeadline(time.Time) error }); ok {
				if err := conn.SetWriteDeadline(record.ExpiresAt); err != nil {
					return written, err
				}
				defer conn.SetWriteDeadline(time.Time{})
			}
			record.Armed = true
			if err := save(); err != nil {
				return written, err
			}
			if !time.Now().Before(record.ExpiresAt) {
				return written, errors.Join(errors.New("SNI bandwidth allowance expired"), finish())
			}
			size := min(len(data), remaining)
			n, err := dst.Write(data[:size])
			if n < 0 || n > size {
				blocked = errors.New("invalid SNI write count")
				return written, blocked
			}
			if upload {
				record.Upload += n
			} else {
				record.Download += n
			}
			record.Armed = false
			remaining -= n
			written += n
			data = data[n:]
			if n < size && err == nil {
				err = io.ErrShortWrite
			}
			if remaining == 0 || err != nil {
				partial := record.Upload+record.Download < sniChunk
				if err = errors.Join(err, finish()); err != nil {
					return written, err
				}
				if partial && len(data) > 0 {
					return written, io.ErrShortWrite
				}
			} else if err := save(); err != nil {
				return written, err
			}
		}
		return written, nil
	}
	return forward, closeChunk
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
