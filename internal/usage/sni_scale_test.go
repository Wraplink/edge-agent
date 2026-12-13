package usage

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Exercise journal fsync, authenticated TLS client and bounded retry under
// synthetic transport delay independently of the PostgreSQL capacity test.
func TestConcurrentSNIJournal(t *testing.T) {
	count := 32
	if os.Getenv("WRAPLINK_SCALE_TEST") == "true" {
		count = 1000
	}
	o, err := OpenOutbox(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	var live, peak, done atomic.Int64
	var reject atomic.Bool
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			ID   string
			Up   int `json:"upload_bytes"`
			Down int `json:"download_bytes"`
		}
		if json.NewDecoder(r.Body).Decode(&in) != nil || in.ID == "" {
			w.WriteHeader(400)
			return
		}
		switch {
		case strings.HasSuffix(r.URL.Path, "/reserve"):
			w.WriteHeader(201)
			json.NewEncoder(w).Encode(map[string]any{"ID": in.ID, "SubscriptionID": "sub", "Bytes": sniChunk, "ExpiresAt": time.Now().Add(time.Minute)})
		case strings.HasSuffix(r.URL.Path, "/settle"):
			n := live.Add(1)
			defer live.Add(-1)
			for p := peak.Load(); n > p && !peak.CompareAndSwap(p, n); p = peak.Load() {
			}
			time.Sleep(10 * time.Millisecond)
			if in.Up != 1024 || in.Down != 1024 {
				t.Error("wrong totals")
			}
			if reject.CompareAndSwap(false, true) {
				w.WriteHeader(503)
				return
			}
			done.Add(1)
			w.WriteHeader(204)
		default:
			w.WriteHeader(204)
		}
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()
	c := Client{URL: server.URL, HTTP: server.Client(), AgentToken: "fixture"}
	c.HTTP.Transport.(*http.Transport).MaxConnsPerHost = 16
	var wg sync.WaitGroup
	start := time.Now()
	for range count {
		wg.Go(func() {
			forward, finish := c.NewSNIForwarder(t.Context(), o, "agent", "192.0.2.1", "sub")
			defer finish()
			for _, up := range []bool{true, false} {
				if n, err := forward(io.Discard, make([]byte, 1024), up); err != nil || n != 1024 {
					t.Errorf("%d: %v", n, err)
					return
				}
			}
		})
	}
	wg.Wait()
	sent := time.Now()
	if c.FlushSNIAllowances(t.Context(), o, "agent") == nil {
		t.Fatal("expected transient failure")
	}
	if pending, err := o.sniAllowances(); err != nil || len(pending) != 1 {
		t.Fatalf("pending %d %v", len(pending), err)
	}
	if err := c.FlushSNIAllowances(t.Context(), o, "agent"); err != nil {
		t.Fatal(err)
	}
	if pending, err := o.sniAllowances(); err != nil || len(pending) != 0 || done.Load() != int64(count) || peak.Load() > 16 {
		t.Fatalf("pending %d done %d peak %d err %v", len(pending), done.Load(), peak.Load(), err)
	}
	t.Logf("%d clients, forwarding %v, settlement and retry %v peak %d", count, sent.Sub(start), time.Since(sent), peak.Load())
}
