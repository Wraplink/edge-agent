package client

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestSharedAllocationTransport(t *testing.T) {
	calls := make(map[string]int)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("Authorization") != "Bearer test-token" || r.Header.Get("X-Network-Agent-ID") != "edge-test" {
			t.Error("incorrect request authentication")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		calls[r.URL.Path]++
		switch r.URL.Path {
		case "/api/v1/internal/network/allocations/poll":
			if body["sni_available"] != float64(2) || body["route_available"] != float64(1) {
				t.Error("incorrect capacity")
			}
			_, _ = w.Write([]byte(`{"leases":[]}`))
		case "/api/v1/internal/network/allocations/report":
			_, _ = w.Write([]byte(`{"ok":true}`))
		case "/api/v1/internal/network/allocations/heartbeat":
			ids, ok := body["lease_ids"].([]any)
			if !ok || len(ids) != 1 || ids[0] != "lease-1" {
				t.Error("incorrect heartbeat IDs")
			}
			_, _ = w.Write([]byte(`{"release_lease_ids":["lease-1"]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	c, err := NewSharedAllocations(server.URL, "edge-test", "test-token")
	if err != nil {
		t.Fatal(err)
	}
	c.httpClient.Transport = server.Client().Transport
	ctx := context.Background()
	if _, err := c.Poll(ctx, 2, 1); err != nil {
		t.Fatal(err)
	}
	if err := c.Report(ctx, ReportRequest{AgentID: "edge-test"}); err != nil {
		t.Fatal(err)
	}
	if err := c.Report(ctx, ReportRequest{AgentID: "other"}); err == nil {
		t.Fatal("mismatched agent accepted")
	}
	ids, err := c.Heartbeat(ctx, []string{"lease-1"})
	if err != nil || len(ids) != 1 || ids[0] != "lease-1" {
		t.Fatalf("heartbeat: %v %v", ids, err)
	}
	if len(calls) != 3 || calls["/api/v1/internal/network/allocations/report"] != 1 {
		t.Fatalf("unexpected calls: %v", calls)
	}
}

func TestSharedAllocationRejectsInvalidCredentials(t *testing.T) {
	for _, v := range [][3]string{{"http://example.org", "edge", "token"}, {"https://example.org", "", "token"}, {"https://example.org", "edge", ""}, {"https://user@example.org", "edge", "token"}} {
		if _, err := NewSharedAllocations(v[0], v[1], v[2]); err == nil {
			t.Fatal("invalid configuration accepted")
		}
	}
}

func TestSharedAllocationRejectsUnauthorized(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusUnauthorized) }))
	defer server.Close()
	c, err := NewSharedAllocations(server.URL, "edge", "token")
	if err != nil {
		t.Fatal(err)
	}
	c.httpClient.Transport = server.Client().Transport
	if _, err := c.Poll(context.Background(), 1, 0); err == nil {
		t.Fatal("unauthorized poll accepted")
	}
}
func TestDisabledHeartbeatReleasesAll(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(`{"disabled":true}`)) }))
	defer server.Close()
	c, err := NewSharedAllocations(server.URL, "edge-test", "test-token")
	if err != nil {
		t.Fatal(err)
	}
	c.httpClient.Transport = server.Client().Transport
	ids, err := c.Heartbeat(context.Background(), []string{"sni", "route"})
	if err != ErrNodeDisabled || len(ids) != 2 {
		t.Fatal(err, ids)
	}
}
