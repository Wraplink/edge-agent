package agent

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	"github.com/wraplink/edge-agent/internal/client"
)

type blockListForwarder struct {
	calls   int
	domains []string
}

func (f *blockListForwarder) Register(string, string) error { return nil }
func (f *blockListForwarder) Remove(string)                 {}
func (f *blockListForwarder) ReplaceBlockList(domains []string) {
	f.calls++
	f.domains = append([]string{}, domains...)
}

func TestHeartbeatSynchronizesBlockList(t *testing.T) {
	responses := []string{
		`{"ok":true,"registered":true,"entitlement_enforced":true,"blocked_domains":["blocked.example"]}`,
		`{"ok":true,"registered":true,"entitlement_enforced":true}`,
		`{"ok":true,"registered":true,"entitlement_enforced":true,"blocked_domains":[]}`,
	}
	index := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/agent/heartbeat" || index >= len(responses) {
			http.Error(w, "unexpected request", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, responses[index])
		index++
	}))
	defer server.Close()
	forwarder := &blockListForwarder{}
	a := &Agent{
		id:           "test-edge",
		dnsClient:    client.New(server.URL, "test-token"),
		dataplane:    &fakeDataplane{},
		sniForwarder: forwarder,
		active:       make(map[string]client.Lease),
		entitlements: make(map[string]client.AccessGrant),
	}
	for i, want := range [][]string{{"blocked.example"}, {"blocked.example"}, {}} {
		if err := a.sendHeartbeat(context.Background()); err != nil {
			t.Fatalf("heartbeat %d: %v", i, err)
		}
		if !reflect.DeepEqual(forwarder.domains, want) {
			t.Fatalf("heartbeat %d: got %v, want %v", i, forwarder.domains, want)
		}
	}
	if forwarder.calls != 2 {
		t.Fatalf("expected two explicit snapshots, got %d", forwarder.calls)
	}
}
