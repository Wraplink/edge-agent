package client

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// SharedAllocations transports lease operations independently of DNS
// registration, origin resolution and entitlement synchronization.
type SharedAllocations struct {
	applied, received       atomic.Int64
	sharedQuota             bool
	baseURL, agentID, token string
	httpClient              *http.Client
}

func NewSharedAllocations(baseURL, agentID, token string) (*SharedAllocations, error) {
	u, err := url.Parse(strings.TrimRight(strings.TrimSpace(baseURL), "/"))
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || strings.TrimSpace(agentID) == "" || strings.TrimSpace(token) == "" {
		return nil, fmt.Errorf("invalid shared allocation credentials or HTTPS URL")
	}
	return &SharedAllocations{baseURL: u.String(), agentID: agentID, token: token, httpClient: &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

func (c *SharedAllocations) SetSharedQuota(enabled bool) { c.sharedQuota = enabled }

func (c *SharedAllocations) post(ctx context.Context, operation string, body any, result any) error {
	data, err := json.Marshal(body)
	if err != nil {
		return err
	}
	path := "/api/v1/internal/network/allocations/" + operation
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+path, bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.Header.Set("X-Node-Applied", strconv.FormatInt(c.applied.Load(), 10))
	req.Header.Set("Content-Type", "application/json")
	if c.sharedQuota {
		req.Header.Set("X-WrapLink-Edge-Quota", "v1")
	}
	req.Header.Set("X-Network-Agent-ID", c.agentID)
	req.Header.Set("Authorization", "Bearer "+c.token)
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return &HTTPStatusError{StatusCode: resp.StatusCode, Path: path, BaseURL: c.baseURL}
	}
	if result == nil {
		return nil
	}
	const maxBytes = 32 << 20
	payload, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return err
	}
	if len(payload) > maxBytes {
		return fmt.Errorf("allocation response too large")
	}
	return json.Unmarshal(payload, result)
}

func (c *SharedAllocations) Poll(ctx context.Context, sni, route int) (PollResponse, error) {
	var response PollResponse
	err := c.post(ctx, "poll", map[string]int{"sni_available": sni, "route_available": route}, &response)
	return response, err
}

func (c *SharedAllocations) Report(ctx context.Context, report ReportRequest) error {
	if report.AgentID != c.agentID {
		return fmt.Errorf("allocation report agent mismatch")
	}
	return c.post(ctx, "report", report, nil)
}

var ErrNodeDisabled = fmt.Errorf("node administratively disabled")

func (c *SharedAllocations) Heartbeat(ctx context.Context, ids []string) ([]string, error) {
	var response struct {
		Version  int64    `json:"version"`
		Disabled bool     `json:"disabled"`
		Release  []string `json:"release_lease_ids"`
	}
	err := c.post(ctx, "heartbeat", map[string][]string{"lease_ids": ids}, &response)
	if err == nil {
		c.received.Store(response.Version)
	}
	if err == nil && response.Disabled {
		return ids, ErrNodeDisabled
	}
	return response.Release, err
}
func (c *SharedAllocations) Applied() { c.applied.Store(c.received.Load()) }
